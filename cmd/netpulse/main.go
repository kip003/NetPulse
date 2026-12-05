package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/term"

	"netpulse/internal/netutil"
	"netpulse/internal/termui"
	"netpulse/pkg/audit"
	"netpulse/pkg/dhcp"
	"netpulse/pkg/dns"
	"netpulse/pkg/lanservices"
	"netpulse/pkg/mtr"
	"netpulse/pkg/netmap"
	"netpulse/pkg/scanner"
	"netpulse/pkg/session"
	"netpulse/pkg/ssh"
	"netpulse/pkg/switchprobe"
)

// Build-time metadata injected via -ldflags "-X main.Version=... -X main.Commit=... -X main.BuildDate=..."
var (
	Version   = "1.1.1"
	Commit    = "dev"
	BuildDate = "unknown"
)

var (
	C_RESET   = termui.Reset
	C_BOLD    = termui.Bold
	C_RED     = termui.Red
	C_GREEN   = termui.Green
	C_YELLOW  = termui.Yellow
	C_CYAN    = termui.Cyan
	C_MAGENTA = termui.Magenta
	C_DIM     = termui.Dim

	childOwnsSIGINT atomic.Bool
)

func applyColorSettings(forceNoColor bool) {
	isTTY := term.IsTerminal(int(os.Stdout.Fd()))
	if forceNoColor || termui.NoColor() || !isTTY {
		termui.SetNoColor(true)
		C_RESET = ""
		C_BOLD = ""
		C_RED = ""
		C_GREEN = ""
		C_YELLOW = ""
		C_CYAN = ""
		C_MAGENTA = ""
		C_DIM = ""
		return
	}
	termui.SetNoColor(false)
	C_RESET = termui.Reset
	C_BOLD = termui.Bold
	C_RED = termui.Red
	C_GREEN = termui.Green
	C_YELLOW = termui.Yellow
	C_CYAN = termui.Cyan
	C_MAGENTA = termui.Magenta
	C_DIM = termui.Dim
}

func extractGlobalFlags(args []string) (filtered []string, noColor bool) {
	filtered = make([]string, 0, len(args))
	for _, a := range args {
		if a == "--no-color" {
			noColor = true
			continue
		}
		filtered = append(filtered, a)
	}
	return filtered, noColor
}

func installSignalCleanupHandler() {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		for sig := range sigCh {
			if sig == os.Interrupt && childOwnsSIGINT.Load() {
				continue
			}
			ssh.DefaultVault.Lock()
			_ = session.DefaultManager.StopAll()
			fmt.Fprintf(os.Stderr, "\n[*] Received %v — locked vault and stopped background sessions.\n", sig)
			os.Exit(130)
		}
	}()
}

func printJSON(v interface{}) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func formatVersionDetails() string {
	hasCommit := Commit != "" && Commit != "dev"
	hasDate := BuildDate != "" && BuildDate != "unknown"
	switch {
	case hasCommit && hasDate:
		return fmt.Sprintf("%s (Native Go Edition | commit=%s | built=%s)", Version, Commit, BuildDate)
	case hasCommit:
		return fmt.Sprintf("%s (Native Go Edition | commit=%s)", Version, Commit)
	case hasDate:
		return fmt.Sprintf("%s (Native Go Edition | built=%s)", Version, BuildDate)
	default:
		return fmt.Sprintf("%s (Native Go Edition)", Version)
	}
}

func banner() {
	fmt.Printf("%s\n", C_BOLD+C_RED+"NetPulse Network Diagnostic Suite"+C_RESET)
	fmt.Printf("%s\n", C_DIM+"Version: "+formatVersionDetails()+C_RESET)
	fmt.Println()
	if statusBar := session.RenderStatusBar(); statusBar != "" {
		fmt.Print(statusBar)
	}
}

var stdinReader = bufio.NewReader(os.Stdin)

func resetStdinReader() {
	mtr.DrainStdin()
	stdinReader = bufio.NewReader(os.Stdin)
}

func readInput(prompt string) (string, bool) {
	fmt.Print(prompt)
	line, err := stdinReader.ReadString('\n')
	if err != nil {
		if len(line) > 0 {
			return strings.TrimSpace(line), true
		}
		return "", false
	}
	return strings.TrimSpace(line), true
}

func resolveOutputPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return p
	}
	pwd, err := os.Getwd()
	if err != nil {
		return p
	}
	return filepath.Join(pwd, p)
}

func detectDefaultSubnet() (scanner.AdapterInfo, string) {
	adapter := scanner.DetectActiveAdapter()
	defaultSubnet := adapter.SubnetCIDR
	if defaultSubnet == "" {
		defaultSubnet = scanner.DetectLocalSubnetCIDR()
	}
	if defaultSubnet == "" {
		defaultSubnet = "192.168.1.0/24"
	}
	return adapter, defaultSubnet
}

func runMTRMenu() {
	for {
		banner()
		fmt.Println("MTR Hop Diagnostics & Continuous Telemetry")
		if session.Count() > 0 {
			fmt.Printf("0) %s📌 Pinned Background Sessions (%d active) [or press 'p']%s\n", C_MAGENTA+C_BOLD, session.Count(), C_RESET)
		}
		fmt.Println("1) Run Continuous MTR Telemetry Monitor (Real-Time Live Dashboard)")
		fmt.Println("2) Run Quick MTR Snapshot Trace (Single Scan)")
		fmt.Println("3) Run Simulated Continuous Telemetry Demo (Showcase Route Flaps & Spikes)")
		fmt.Println("4) Exit to Main Menu")

		choice, ok := readInput("Choose an action [1-4, default 1]: ")
		if !ok || choice == "4" || strings.EqualFold(choice, "q") {
			return
		}
		if choice == "0" || strings.EqualFold(choice, "p") {
			session.InteractiveMenu(stdinReader)
			resetStdinReader()
			continue
		}
		if choice == "" {
			choice = "1"
		}

		switch choice {
		case "1":
			target, _ := readInput("Target host or IP [default 1.1.1.1]: ")
			if target == "" {
				target = "1.1.1.1"
			}
			intervalStr, _ := readInput("Probe interval in seconds [default 4.0]: ")
			interval := 4.0
			if f, err := strconv.ParseFloat(intervalStr, 64); err == nil && f > 0 {
				interval = f
			}
			bellInput, _ := readInput("Enable audio alert bell on anomalies? (y/N) [default N]: ")
			bell := strings.HasPrefix(strings.ToLower(bellInput), "y")

			cyclesStr, _ := readInput("Max cycles (leave blank for continuous until 'q'): ")
			cycles := 0
			if c, err := strconv.Atoi(cyclesStr); err == nil && c > 0 {
				cycles = c
			}

			fmt.Printf("\n[*] Starting Continuous MTR Telemetry for %s...\n", target)
			mon := mtr.NewContinuousMTRMonitor(target, interval, bell)
			err := mon.Run(cycles)
			resetStdinReader()
			if err != nil {
				fmt.Printf("%s[!] Continuous MTR Error: %v%s\n", C_RED, err, C_RESET)
				_, _ = readInput("\nPress Enter to return to MTR menu...")
			} else if !mon.IsPinned() {
				savePrompt, ok := readInput("\nExport markdown telemetry report? (y/N) [default N]: ")
				if ok && strings.HasPrefix(strings.ToLower(savePrompt), "y") {
					cleanTarget := netutil.SanitizeFilename(target)
					filename := fmt.Sprintf("netpulse_mtr_events_%s_%s.md", cleanTarget, time.Now().Format("20060102_150405"))
					absPath := resolveOutputPath(filename)
					if err := mon.ExportContinuousMarkdown(absPath); err == nil {
						fmt.Printf("%s[+] Telemetry report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
					} else {
						fmt.Printf("%s[!] Failed to export report: %v%s\n", C_RED, err, C_RESET)
					}
					_, _ = readInput("\nPress Enter to return to MTR menu...")
				}
			}

		case "2":
			target, _ := readInput("Target host or IP [default 1.1.1.1]: ")
			if target == "" {
				target = "1.1.1.1"
			}
			countStr, _ := readInput("Probe cycle count [default 3]: ")
			count := 3
			if c, err := strconv.Atoi(countStr); err == nil && c > 0 {
				count = c
			}
			intervalStr, _ := readInput("Probe interval in seconds [default 4.0]: ")
			interval := 4.0
			if f, err := strconv.ParseFloat(intervalStr, 64); err == nil && f > 0 {
				interval = f
			}

			fmt.Printf("\n[*] Running MTR trace to %s (%d cycles, %.1fs interval)...\n", target, count, interval)
			result, err := mtr.RunMTRCycle(target, count, interval)
			resetStdinReader()
			if err != nil {
				fmt.Printf("%s[!] MTR Error: %v%s\n", C_RED, err, C_RESET)
			} else {
				fmt.Println(mtr.FormatMTRTable(result, target))
				savePrompt, ok := readInput("\nExport markdown MTR report? (y/N) [default N]: ")
				if ok && strings.HasPrefix(strings.ToLower(savePrompt), "y") {
					cleanTarget := netutil.SanitizeFilename(target)
					filename := fmt.Sprintf("netpulse_mtr_report_%s_%s.md", cleanTarget, time.Now().Format("20060102_150405"))
					absPath := resolveOutputPath(filename)
					if err := mtr.ExportMarkdownReport(result, target, absPath); err == nil {
						fmt.Printf("%s[+] MTR report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
					} else {
						fmt.Printf("%s[!] Failed to export report: %v%s\n", C_RED, err, C_RESET)
					}
				}
			}
			_, _ = readInput("\nPress Enter to return to MTR menu...")

		case "3":
			target := "1.1.1.1"
			fmt.Println("\n[*] Running Simulated Continuous Telemetry Demo (18 cycles)...")
			fmt.Println("    Demonstrating real-time baseline tracking, route flap detection, latency spikes, and jitter sparklines.")
			time.Sleep(1 * time.Second)
			mon := mtr.NewContinuousMTRMonitor(target, 0.5, true)
			err := mon.RunSimulated(18)
			resetStdinReader()
			if err != nil {
				fmt.Printf("%s[!] Simulation Error: %v%s\n", C_RED, err, C_RESET)
				_, _ = readInput("\nPress Enter to return to MTR menu...")
			} else if !mon.IsPinned() {
				savePrompt, ok := readInput("\nExport simulated markdown report? (y/N) [default N]: ")
				if ok && strings.HasPrefix(strings.ToLower(savePrompt), "y") {
					filename := fmt.Sprintf("netpulse_mtr_simulation_demo_%s.md", time.Now().Format("20060102_150405"))
					absPath := resolveOutputPath(filename)
					if err := mon.ExportContinuousMarkdown(absPath); err == nil {
						fmt.Printf("%s[+] Simulated report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
					} else {
						fmt.Printf("%s[!] Failed to export report: %v%s\n", C_RED, err, C_RESET)
					}
					_, _ = readInput("\nPress Enter to return to MTR menu...")
				}
			}

		default:
			fmt.Println("Invalid selection. Please try again.")
		}
	}
}

func runSwitchMenu() {
	for {
		banner()
		fmt.Println("Switch Discovery & Topology Mapping (LLDP/CDP, Network Map)")
		fmt.Println("1) Sniff Live LLDP & CDP Frames (Requires Direct Physical Ethernet to Switch)")
		fmt.Println("2) Run Multi-Vendor Switch Discovery Demo (Cisco, Fortinet, Meraki, Netgear)")
		fmt.Println("3) Ingest & Analyze PCAP / PCAPNG Packet Capture File")
		fmt.Println("4) Generate Local Network Topology & Security Map (Markdown / JSON)")
		fmt.Println("5) Exit to Main Menu")

		choice, ok := readInput("Choose an action [1-5, default 1]: ")
		if !ok || choice == "5" || strings.EqualFold(choice, "q") {
			return
		}
		if choice == "" {
			choice = "1"
		}

		switch choice {
		case "1":
			timeoutStr, _ := readInput("Listen timeout in seconds (switches beacon every ~30-60s) [default 35]: ")
			timeoutSec := 35
			if t, err := strconv.Atoi(timeoutStr); err == nil && t > 0 {
				timeoutSec = t
			}

			fmt.Printf("\n[*] Sniffing for switch LLDP/CDP frames (up to %ds timeout, auto-exits once detected)...\n", timeoutSec)
			neighbors, err := switchprobe.DiscoverNeighbors(time.Duration(timeoutSec) * time.Second)
			if err != nil {
				fmt.Printf("%s[!] Switch Discovery Error: %v%s\n", C_RED, err, C_RESET)
			} else {
				switchprobe.DisplaySwitchReport(neighbors)
				if len(neighbors) > 0 {
					savePrompt, _ := readInput("Export Markdown switch discovery report? (y/N) [default N]: ")
					if strings.HasPrefix(strings.ToLower(savePrompt), "y") {
						filename := fmt.Sprintf("netpulse_switch_report_%s.md", time.Now().Format("20060102_150405"))
						absPath := resolveOutputPath(filename)
						if err := switchprobe.ExportMarkdownReport(neighbors, absPath); err == nil {
							fmt.Printf("%s[+] Switch discovery report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
						} else {
							fmt.Printf("%s[!] Failed to export switch report: %v%s\n", C_RED, err, C_RESET)
						}
					}
				}
			}

		case "2":
			vendor, _ := readInput("Select vendor filter (all, cisco, fortinet, meraki, netgear) [default all]: ")
			if vendor == "" {
				vendor = "all"
			}
			exportAns, _ := readInput("Export demo switch report to Markdown? (y/N) [default N]: ")
			exportMD := strings.HasPrefix(strings.ToLower(exportAns), "y")
			fmt.Printf("\n[*] Running Switch Discovery Demonstration Mode (Vendor: %s)...\n", vendor)
			switchprobe.RunSwitchDemo(vendor, exportMD)

		case "3":
			pcapPath, _ := readInput("Path to .pcap or .pcapng file [default samples/switch_discovery_demo.pcap]: ")
			if pcapPath == "" {
				pcapPath = "samples/switch_discovery_demo.pcap"
			}
			fmt.Printf("\n[*] Ingesting and analyzing %s...\n", pcapPath)
			report, err := switchprobe.RunPCAPSwitchAnalysis(pcapPath, false)
			if err != nil {
				fmt.Printf("%s[!] PCAP Analysis Error: %v%s\n", C_RED, err, C_RESET)
			} else if report != nil && len(report.Neighbors) > 0 {
				savePrompt, _ := readInput("Export Markdown switch report? (y/N) [default N]: ")
				if strings.HasPrefix(strings.ToLower(savePrompt), "y") {
					filename := fmt.Sprintf("netpulse_switch_pcap_report_%s.md", time.Now().Format("20060102_150405"))
					absPath := resolveOutputPath(filename)
					if err := switchprobe.ExportMarkdownReport(report.Neighbors, absPath); err == nil {
						fmt.Printf("%s[+] Switch discovery report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
					} else {
						fmt.Printf("%s[!] Failed to export switch report: %v%s\n", C_RED, err, C_RESET)
					}
				}
			}

		case "4":
			adapter, defaultSubnet := detectDefaultSubnet()
			if adapter.Name != "" && adapter.IP != "" {
				fmt.Printf("%s[*] Detected Active Adapter: %s (IP: %s, Subnet: %s)%s\n", C_CYAN, adapter.Name, adapter.IP, defaultSubnet, C_RESET)
			}
			subnet, _ := readInput(fmt.Sprintf("Target Subnet CIDR for topology map [default %s]: ", defaultSubnet))
			if subnet == "" {
				subnet = defaultSubnet
			}
			gw := netutil.DetectDefaultGateway()
			if gw == "" {
				gw = adapter.Gateway
			}
			fmt.Printf("\n[*] Building Network Topology & Security Map for %s...\n", subnet)
			devices, err := netmap.ScanSubnet(subnet)
			if err != nil {
				fmt.Printf("%s[!] Network Map Error: %v%s\n", C_RED, err, C_RESET)
			} else {
				fmt.Println()
				fmt.Println(netmap.RenderNetworkMap(devices, gw, subnet))
				fmt.Println()
				formatChoice, _ := readInput("Export topology map? [M]arkdown, [J]SON, or [N]o [default N]: ")
				formatChoice = strings.ToLower(strings.TrimSpace(formatChoice))
				if formatChoice == "m" || formatChoice == "markdown" {
					cleanCIDR := netutil.SanitizeFilename(subnet)
					absPath := resolveOutputPath(fmt.Sprintf("netpulse_netmap_%s_%s.md", cleanCIDR, time.Now().Format("20060102_150405")))
					if err := netmap.ExportMarkdown(devices, gw, subnet, absPath); err == nil {
						fmt.Printf("%s[+] Topology Markdown map exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
					} else {
						fmt.Printf("%s[!] Failed to export Markdown map: %v%s\n", C_RED, err, C_RESET)
					}
				} else if formatChoice == "j" || formatChoice == "json" {
					cleanCIDR := netutil.SanitizeFilename(subnet)
					absPath := resolveOutputPath(fmt.Sprintf("netpulse_netmap_%s_%s.json", cleanCIDR, time.Now().Format("20060102_150405")))
					if err := netmap.ExportJSON(devices, gw, subnet, absPath); err == nil {
						fmt.Printf("%s[+] Topology JSON map exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
					} else {
						fmt.Printf("%s[!] Failed to export JSON map: %v%s\n", C_RED, err, C_RESET)
					}
				}
			}

		default:
			fmt.Println("Invalid selection. Please try again.")
			continue
		}

		_, _ = readInput("\nPress Enter to return to Switch menu...")
	}
}

func runDNSBench() {
	banner()
	fmt.Println("DNS Benchmark & Global Resolver Speed Ranking")

	domain, _ := readInput("Domain to benchmark [default google.com]: ")
	if domain == "" {
		domain = "google.com"
	}

	recordType, _ := readInput("Record type (A, AAAA, MX, TXT) [default A]: ")
	if recordType == "" {
		recordType = "A"
	}

	probesStr, _ := readInput("Probe cycles per resolver [default 3]: ")
	probes := 3
	if p, err := strconv.Atoi(probesStr); err == nil && p > 0 {
		probes = p
	}

	fmt.Printf("\n[*] Benchmarking resolution for '%s' (%s) across host resolvers and global Anycast benchmark servers...\n", domain, recordType)
	results, err := dns.BenchmarkDNS(domain, recordType, nil, probes, true)
	if err != nil {
		fmt.Printf("%s[!] DNS Benchmark error: %v%s\n", C_RED, err, C_RESET)
	} else {
		dns.DisplayDNSResults(domain, recordType, results)
		savePrompt, _ := readInput("Export Markdown DNS benchmark report? (y/N) [default N]: ")
		if strings.HasPrefix(strings.ToLower(savePrompt), "y") {
			cleanDomain := netutil.SanitizeFilename(domain)
			filename := fmt.Sprintf("netpulse_dns_benchmark_%s_%s.md", cleanDomain, time.Now().Format("20060102_150405"))
			absPath := resolveOutputPath(filename)
			var hostCfg *dns.HostDNSConfig
			if len(results) > 0 {
				hostCfg = results[0].HostConfig
			}
			if err := dns.ExportMarkdownReport(domain, recordType, results, hostCfg, absPath); err == nil {
				fmt.Printf("%s[+] DNS benchmark report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
			} else {
				fmt.Printf("%s[!] Failed to export DNS report: %v%s\n", C_RED, err, C_RESET)
			}
		}
	}

	_, _ = readInput("\nPress Enter to return to Main Menu...")
}

func runSubnetAndSecurityMenu() {
	for {
		banner()
		fmt.Println("Local Subnet Scanner, LAN Services & Security Audit")
		fmt.Println("1) Run Concurrent Subnet Scan (Devices, OUI Vendors, Hostnames & Roles)")
		fmt.Println("2) LAN Infrastructure Services Audit (NTP, DNS, NetBIOS/WINS, AD, SMB, Web)")
		fmt.Println("3) DHCP Lease & Active Directory Domain Controller Discovery")
		fmt.Println("4) Client Security Port & Banner Audit (Telnet, RDP, VNC, Redis, DBs, SMB)")
		fmt.Println("5) Exit to Main Menu")

		choice, ok := readInput("Choose an action [1-5, default 1]: ")
		if !ok || choice == "5" || strings.EqualFold(choice, "q") {
			return
		}
		if choice == "" {
			choice = "1"
		}

		switch choice {
		case "1":
			adapter, defaultSubnet := detectDefaultSubnet()
			if adapter.Name != "" && adapter.IP != "" {
				fmt.Printf("%s[*] Detected Active Adapter: %s (IP: %s, Subnet: %s)%s\n", C_CYAN, adapter.Name, adapter.IP, defaultSubnet, C_RESET)
			}

			subnet, _ := readInput(fmt.Sprintf("Target Subnet CIDR [default %s]: ", defaultSubnet))
			if subnet == "" {
				subnet = defaultSubnet
			}

			fmt.Printf("\n[*] Scanning subnet %s with concurrent multi-port detection...\n", subnet)
			sc := scanner.NewSubnetScanner(50)
			devices, err := sc.ScanSubnet(subnet)
			if err != nil {
				fmt.Printf("%s[!] Scan Error: %v%s\n", C_RED, err, C_RESET)
			} else {
				sc.DisplayResults(devices, subnet)

				cleanCIDR := netutil.SanitizeFilename(subnet)
				defaultFilename := fmt.Sprintf("subnet_scan_report_%s.md", cleanCIDR)

				filePrompt := fmt.Sprintf("\nExport report filename (.md or .json) [default %s, or 'n' to skip]: ", defaultFilename)
				chosenFile, _ := readInput(filePrompt)
				chosenFile = strings.TrimSpace(chosenFile)

				if strings.EqualFold(chosenFile, "n") || strings.EqualFold(chosenFile, "no") {
					fmt.Println("[*] Skipping report export.")
				} else {
					if chosenFile == "" {
						chosenFile = defaultFilename
					}
					isJSON := strings.HasSuffix(strings.ToLower(chosenFile), ".json")
					if !isJSON && !strings.HasSuffix(strings.ToLower(chosenFile), ".md") {
						chosenFile += ".md"
					}

					absPath := resolveOutputPath(chosenFile)

					appendMode := false
					proceed := true

					if _, err := os.Stat(absPath); err == nil {
						fmt.Printf("%s[!] File already exists: %s%s\n", C_YELLOW+C_BOLD, absPath, C_RESET)
						actionPrompt := "Action: [O]verwrite (default), [A]ppend, or [C]ancel? [O/a/c]: "
						if isJSON {
							actionPrompt = "Action: [O]verwrite (default) or [C]ancel? [O/c]: "
						}
						action, _ := readInput(actionPrompt)
						action = strings.ToLower(strings.TrimSpace(action))
						switch {
						case !isJSON && (action == "a" || action == "append"):
							appendMode = true
						case action == "c" || action == "cancel":
							proceed = false
							fmt.Println("[*] Export cancelled.")
						default:
							appendMode = false
						}
					}

					if proceed {
						var exportErr error
						if isJSON {
							exportErr = sc.ExportJSON(devices, subnet, absPath)
						} else if appendMode {
							exportErr = sc.ExportMarkdownAppend(devices, subnet, absPath)
						} else {
							exportErr = sc.ExportMarkdown(devices, subnet, absPath)
						}

						if exportErr != nil {
							fmt.Printf("%s[!] Failed to export report: %v%s\n", C_RED, exportErr, C_RESET)
						} else {
							actionLabel := "exported"
							if appendMode {
								actionLabel = "appended"
							}
							fmt.Printf("%s[+] Report successfully %s to: %s%s\n", C_GREEN+C_BOLD, actionLabel, absPath, C_RESET)
						}
					}
				}
			}

		case "2":
			candidates := lanservices.AutoDetectLANTargets()
			defaultTarget := "192.168.1.1"
			if len(candidates) > 0 {
				defaultTarget = candidates[0]
			}
			target, _ := readInput(fmt.Sprintf("Target LAN IP to audit [default %s]: ", defaultTarget))
			if target == "" {
				target = defaultTarget
			}
			fmt.Printf("\n[*] Probing LAN infrastructure services on %s...\n", target)
			records := lanservices.ScanHostServices(target)
			lanservices.DisplayHostServicesReport(target, records)

		case "3":
			fmt.Println("\n[*] Inspecting local DHCP lease records...")
			leases, err := dhcp.DiscoverDHCPLeases()
			if err != nil {
				fmt.Printf("%s[!] DHCP Discovery Error: %v%s\n", C_RED, err, C_RESET)
			} else {
				dhcp.DisplayDHCPReport(leases, nil)
			}

			defaultDomain := ""
			for _, l := range leases {
				if l.DomainName != "" && !strings.EqualFold(l.DomainName, "local") && !strings.EqualFold(l.DomainName, "lan") {
					defaultDomain = l.DomainName
					break
				}
			}
			prompt := "Query Active Directory SRV records for domain (leave blank to skip): "
			if defaultDomain != "" {
				prompt = fmt.Sprintf("Query Active Directory SRV records for domain [default %s, or 'n' to skip]: ", defaultDomain)
			}
			domain, _ := readInput(prompt)
			if domain == "" {
				domain = defaultDomain
			}
			if domain != "" && !strings.EqualFold(domain, "n") && !strings.EqualFold(domain, "no") {
				fmt.Printf("\n[*] Querying Active Directory SRV records for '%s'...\n", domain)
				dcs, errAD := dhcp.DiscoverADDomainControllers(domain)
				if errAD != nil && len(dcs) == 0 {
					fmt.Printf("%s[!] AD SRV Lookup: %v%s\n", C_YELLOW, errAD, C_RESET)
				}
				dhcp.DisplayADReport(domain, dcs, true)
			}

		case "4":
			adapter, defaultSubnet := detectDefaultSubnet()
			if adapter.Name != "" && adapter.IP != "" {
				fmt.Printf("%s[*] Detected Active Adapter: %s (IP: %s, Subnet: %s)%s\n", C_CYAN, adapter.Name, adapter.IP, defaultSubnet, C_RESET)
			}
			target, _ := readInput(fmt.Sprintf("Target IP or CIDR to audit (or 'demo') [default %s]: ", defaultSubnet))
			if target == "" {
				target = defaultSubnet
			}
			if strings.EqualFold(target, "demo") {
				audit.RunSecuritySimulation()
			} else if strings.Contains(target, "/") {
				fmt.Printf("\n[*] Running Client Security Port & Banner Audit on %s...\n", target)
				results, err := audit.AuditSubnet(target, 40)
				if err != nil {
					fmt.Printf("%s[!] Security Audit Error: %v%s\n", C_RED, err, C_RESET)
				} else {
					audit.DisplaySecurityScorecard(results)
				}
			} else {
				fmt.Printf("\n[*] Probing exposed client services & banners on %s...\n", target)
				findings, err := audit.ProbeHostSecurity(target, 600*time.Millisecond)
				if err != nil {
					fmt.Printf("%s[!] Security Probe Error: %v%s\n", C_RED, err, C_RESET)
				} else if len(findings) == 0 {
					audit.DisplaySecurityScorecard(nil)
				} else {
					audit.DisplaySecurityScorecard(map[string]audit.DeviceResult{
						target: {IP: target, Hostname: target, Findings: findings},
					})
				}
			}

		default:
			fmt.Println("Invalid selection. Please try again.")
			continue
		}

		_, _ = readInput("\nPress Enter to return to Subnet & Security menu...")
	}
}

func runSiteAuditMenu() {
	banner()
	fmt.Println("Unified Site Audit & Executive Health Scorecard (All-In-One)")

	target, _ := readInput("WAN Target for MTR [default 1.1.1.1]: ")
	if target == "" {
		target = "1.1.1.1"
	}

	adapter, defaultSubnet := detectDefaultSubnet()
	if adapter.Name != "" && adapter.IP != "" {
		fmt.Printf("%s[*] Detected Active Adapter: %s (IP: %s, Subnet: %s)%s\n", C_CYAN, adapter.Name, adapter.IP, defaultSubnet, C_RESET)
	}

	subnet, _ := readInput(fmt.Sprintf("Local LAN Subnet CIDR [default %s]: ", defaultSubnet))
	if subnet == "" {
		subnet = defaultSubnet
	}

	fmt.Printf("\n[*] Executing Unified Site Audit concurrently across WAN, DNS, and Subnet...\n")
	result, err := audit.RunSiteAudit(target, subnet, false)
	if err != nil {
		fmt.Printf("%s[!] Site Audit Error: %v%s\n", C_RED, err, C_RESET)
	} else {
		printSiteAuditSummary(result)

		filename := "site_audit_report.md"
		absPath := resolveOutputPath(filename)
		if errExp := audit.ExportSiteAuditMarkdown(result, absPath); errExp != nil {
			fmt.Printf("\n%s[!] Failed to export Executive Markdown Report: %v%s\n", C_RED, errExp, C_RESET)
		} else {
			fmt.Printf("\n%s[+] Full Executive Markdown Report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
		}
	}

	_, _ = readInput("\nPress Enter to return to Main Menu...")
}

func printSiteAuditSummary(result *audit.AuditResult) {
	fmt.Printf("\n%s=== NetPulse Executive Health Scorecard ===%s\n", C_BOLD, C_RESET)
	fmt.Printf("Health Grade : %s%s%s (Score: %.1f / 100 | Elapsed: %.1fs)\n",
		C_BOLD, result.Scorecard.Grade, C_RESET, result.Scorecard.TotalScore, result.ElapsedSec)
	fmt.Printf("WAN Score    : %.1f / 30.0 (Target: %s, Hops: %d, Loss: %.1f%%)\n",
		result.Scorecard.WANScore, result.WANStats.TargetIP, result.WANStats.TotalHops, result.WANStats.LossPct)
	fmt.Printf("DNS Score    : %.1f / 25.0 (Fastest: %s in %.1fms)\n",
		result.Scorecard.DNSScore, result.DNSStats.FastestResolver, result.DNSStats.FastestRTTMs)
	fmt.Printf("LAN Score    : %.1f / 20.0 (Subnet: %s, Active Hosts: %d)\n",
		result.Scorecard.LANScore, result.LANStats.Subnet, result.LANStats.ActiveHosts)
	fmt.Printf("Sec Score    : %.1f / 25.0\n", result.Scorecard.SecScore)

	if len(result.Scorecard.Deductions) > 0 {
		fmt.Println("\nIdentified Risks:")
		for _, d := range result.Scorecard.Deductions {
			fmt.Printf("  • %s\n", d)
		}
	}
}

func printVersion() {
	fmt.Printf("NetPulse %s\n", formatVersionDetails())
}

func printHelp() {
	banner()
	fmt.Println("Usage: netpulse [GLOBAL FLAGS] [COMMAND | TARGET] [OPTIONS]")
	fmt.Println("")
	fmt.Println("Global Flags:")
	fmt.Println("  --no-color                  Disable ANSI colors (also honors NO_COLOR and non-TTY stdout)")
	fmt.Println("")
	fmt.Println("Commands:")
	fmt.Println("  (no args)                   Launch interactive console menu")
	fmt.Println("  --version, -v               Display NetPulse version and exit")
	fmt.Println("  --help, -h                  Show this help reference")
	fmt.Println("  ssh [subcommand]            NetPulse SSH Fleet Session Manager")
	fmt.Println("                              Subcommands: (interactive), list [--json], connect <host|name>,")
	fmt.Println("                                           exec <target|all> [-t <sec>] [--json] <cmd...>,")
	fmt.Println("                                           known-hosts [list | remove <host>] [--json]")
	fmt.Println("  mtr [target] [flags]        Continuous Real-Time MTR Telemetry Monitor")
	fmt.Println("                              Flags: --snapshot, -c <cycles>, -i <sec>, --gw-interval <sec>, -b, -o <file>, --json, --demo")
	fmt.Println("  switch [flags]              Discover connected switches (LLDP/CDP)")
	fmt.Println("                              Flags: [timeout_sec], --pcap <file>, --demo [vendor], -o <file>, --json")
	fmt.Println("  dns [domain] [flags]        Benchmark DNS resolvers against domain")
	fmt.Println("                              Flags: -t/--type <A|AAAA|MX|TXT>, -p/--probes <N>, -o <file>, --json")
	fmt.Println("  subnet [cidr] [flags]       Scan subnet CIDR (e.g. netpulse subnet 192.168.1.0/24)")
	fmt.Println("                              Flags: -o/--output <file>, -a/--append, --json")
	fmt.Println("  lanservices [ip] [flags]    Audit LAN infrastructure services (NTP, DNS, NetBIOS, AD, SMB, Web)")
	fmt.Println("                              Flags: --ntp, --json")
	fmt.Println("  dhcp [flags]                Discover local DHCP leases and Active Directory Domain Controllers")
	fmt.Println("                              Flags: --ad <domain>, --demo, --json")
	fmt.Println("  security [ip|cidr] [flags]  Run Client Security Port & Banner Audit")
	fmt.Println("                              Flags: --demo, --json")
	fmt.Println("  netmap [cidr] [flags]       Generate Local Network Topology & Security Map")
	fmt.Println("                              Flags: -o/--output <file>, --json")
	fmt.Println("  audit [target] [cidr]       Run Unified Site Audit & Executive Health Scorecard")
	fmt.Println("                              Flags: -o/--output <file>, --demo, --json")
	fmt.Println("  <target IP/host>            Launch Continuous MTR diagnostics to destination")
	fmt.Println("")
}

func main() {
	termui.EnableVirtualTerminal()
	cliArgs, noColorFlag := extractGlobalFlags(os.Args[1:])
	applyColorSettings(noColorFlag)
	installSignalCleanupHandler()

	if len(cliArgs) > 0 {
		arg := strings.ToLower(cliArgs[0])
		switch arg {
		case "--version", "-v", "version":
			printVersion()
			return
		case "--help", "-h", "help":
			printHelp()
			return
		case "ssh":
			runSSHCLI(cliArgs[1:])
			return
		case "mtr":
			runMTRCLI(cliArgs[1:])
			return
		case "switch":
			runSwitchCLI(cliArgs[1:])
			return
		case "dns":
			runDNSCLI(cliArgs[1:])
			return
		case "subnet", "scan":
			runSubnetCLI(cliArgs[1:])
			return
		case "lanservices":
			runLANServicesCLI(cliArgs[1:])
			return
		case "dhcp":
			runDHCPCLI(cliArgs[1:])
			return
		case "security":
			runSecurityCLI(cliArgs[1:])
			return
		case "netmap":
			runNetMapCLI(cliArgs[1:])
			return
		case "audit":
			runAuditCLI(cliArgs[1:])
			return
		default:
			if !strings.HasPrefix(cliArgs[0], "-") {
				target := cliArgs[0]
				mon := mtr.NewContinuousMTRMonitor(target, 4.0, false)
				childOwnsSIGINT.Store(true)
				err := mon.Run(0)
				childOwnsSIGINT.Store(false)
				if err != nil {
					result, cycleErr := mtr.RunMTRCycle(target, 3, 4.0)
					if cycleErr != nil {
						fmt.Printf("%s[!] MTR Error: %v%s\n", C_RED, cycleErr, C_RESET)
						os.Exit(1)
					}
					fmt.Println(mtr.FormatMTRTable(result, target))
				}
				return
			}
			printHelp()
			return
		}
	}

	for {
		banner()
		fmt.Println("Main Menu")
		if session.Count() > 0 {
			fmt.Printf("0) %s📌 Pinned Background Sessions & Task Switcher (%d active) [or press 'p']%s\n", C_MAGENTA+C_BOLD, session.Count(), C_RESET)
		}
		fmt.Println("1) NetPulse SSH: Fleet Session Manager & Multi-Device Deployment")
		fmt.Println("2) Run Continuous MTR Hop Diagnostics & Real-Time Telemetry")
		fmt.Println("3) Run Switch Discovery & Topology Mapping (LLDP/CDP, Network Map)")
		fmt.Println("4) Run DNS Benchmark & Propagation Check")
		fmt.Println("5) Local Subnet Scanner, LAN Services & Security Audit")
		fmt.Println("6) Run Unified Site Audit & Executive Health Scorecard (All-In-One)")
		fmt.Println("7) Exit")

		choice, ok := readInput("Choose an action [1-7, default 1]: ")
		if !ok || choice == "7" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "exit") {
			ssh.DefaultVault.Lock()
			_ = session.DefaultManager.StopAll()
			fmt.Println("Exiting NetPulse. Happy networking!")
			return
		}
		if choice == "" {
			choice = "1"
		}

		if choice == "0" || strings.EqualFold(choice, "p") {
			childOwnsSIGINT.Store(true)
			session.InteractiveMenu(stdinReader)
			childOwnsSIGINT.Store(false)
			resetStdinReader()
			continue
		}

		switch choice {
		case "1":
			runSSHMenu()
			resetStdinReader()
		case "2":
			childOwnsSIGINT.Store(true)
			runMTRMenu()
			childOwnsSIGINT.Store(false)
			resetStdinReader()
		case "3":
			runSwitchMenu()
			resetStdinReader()
		case "4":
			runDNSBench()
			resetStdinReader()
		case "5":
			runSubnetAndSecurityMenu()
			resetStdinReader()
		case "6":
			runSiteAuditMenu()
			resetStdinReader()
		default:
			fmt.Println("Invalid selection. Please try again.")
		}
	}
}

type mtrCLIOptions struct {
	target     string
	cycles     int
	interval   float64
	gwInterval float64
	snapshot   bool
	demo       bool
	bell       bool
	jsonMode   bool
	outputFile string
	showHelp   bool
}

func parseMTRFlags(args []string) mtrCLIOptions {
	opts := mtrCLIOptions{
		target:     "1.1.1.1",
		interval:   4.0,
		gwInterval: 1.0,
	}
	targetSet := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--help" || a == "-h":
			opts.showHelp = true
			return opts
		case a == "--snapshot" || a == "--once" || a == "-r":
			opts.snapshot = true
		case a == "--demo" || a == "--sim" || a == "--simulate":
			opts.demo = true
		case a == "--bell" || a == "-b":
			opts.bell = true
		case a == "--json":
			opts.jsonMode = true
		case a == "-o" || a == "--output":
			if i+1 < len(args) {
				opts.outputFile = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--output="):
			opts.outputFile = strings.TrimPrefix(a, "--output=")
		case a == "--gw-interval" || a == "--gwi":
			if i+1 < len(args) {
				if f, err := strconv.ParseFloat(args[i+1], 64); err == nil && f > 0 {
					opts.gwInterval = f
					i++
				}
			}
		case a == "-i" || a == "--interval":
			if i+1 < len(args) {
				if f, err := strconv.ParseFloat(args[i+1], 64); err == nil && f > 0 {
					opts.interval = f
					i++
				}
			}
		case a == "-c" || a == "--cycles":
			if i+1 < len(args) {
				if c, err := strconv.Atoi(args[i+1]); err == nil && c > 0 {
					opts.cycles = c
					i++
				}
			}
		case !strings.HasPrefix(a, "-"):
			if !targetSet {
				opts.target = a
				targetSet = true
			} else if c, err := strconv.Atoi(a); err == nil && c > 0 {
				opts.cycles = c
			}
		}
	}
	return opts
}

func runMTRCLI(args []string) {
	opts := parseMTRFlags(args)
	if opts.showHelp {
		fmt.Println("Usage: netpulse mtr [TARGET] [CYCLES] [OPTIONS]")
		fmt.Println("")
		fmt.Println("Options:")
		fmt.Println("  --snapshot, -r         Run static multi-cycle snapshot trace and display report")
		fmt.Println("  -c, --cycles <N>       Number of probe cycles to run (default: continuous)")
		fmt.Println("  -i, --interval <sec>   WAN probe interval between cycles in seconds (default: 4.0s)")
		fmt.Println("  --gw-interval <sec>    Pre-public NAT gateway probe interval in seconds (default: 1.0s)")
		fmt.Println("  -b, --bell             Enable audio terminal bell on packet loss or latency spikes")
		fmt.Println("  -o, --output <file>    Export Markdown telemetry report to file")
		fmt.Println("  --json                 Emit structured JSON (implies --snapshot)")
		fmt.Println("  --demo                 Launch simulated live continuous MTR telemetry session")
		fmt.Println("  --help, -h             Show this help message")
		return
	}

	if opts.demo {
		fmt.Println("[*] Launching NetPulse Continuous MTR Simulated Telemetry Demo...")
		mon := mtr.NewContinuousMTRMonitor("1.1.1.1", 0.5, true)
		childOwnsSIGINT.Store(true)
		_ = mon.RunSimulated(18)
		childOwnsSIGINT.Store(false)
		if opts.outputFile != "" {
			absPath := resolveOutputPath(opts.outputFile)
			if err := mon.ExportContinuousMarkdown(absPath); err != nil {
				fmt.Printf("%s[!] Failed to export report: %v%s\n", C_RED, err, C_RESET)
			} else {
				fmt.Printf("%s[+] Telemetry report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
			}
		}
		return
	}

	if opts.snapshot || opts.jsonMode {
		cycles := opts.cycles
		if cycles <= 0 {
			cycles = 3
		}
		if !opts.jsonMode {
			fmt.Printf("[*] Running MTR snapshot trace to %s (%d cycles, %.1fs interval)...\n", opts.target, cycles, opts.interval)
		}
		result, err := mtr.RunMTRCycle(opts.target, cycles, opts.interval)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] MTR Error: %v%s\n", C_RED, err, C_RESET)
			os.Exit(1)
		}
		if opts.jsonMode {
			payload := map[string]interface{}{
				"target":   opts.target,
				"cycles":   cycles,
				"interval": opts.interval,
				"report":   result.Report,
			}
			_ = printJSON(payload)
		} else {
			fmt.Println(mtr.FormatMTRTable(result, opts.target))
		}
		if opts.outputFile != "" {
			absPath := resolveOutputPath(opts.outputFile)
			if err := mtr.ExportMarkdownReport(result, opts.target, absPath); err != nil {
				fmt.Fprintf(os.Stderr, "%s[!] Failed to export report: %v%s\n", C_RED, err, C_RESET)
			} else if !opts.jsonMode {
				fmt.Printf("%s[+] MTR report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
			}
		}
		return
	}

	mon := mtr.NewContinuousMTRMonitor(opts.target, opts.interval, opts.bell)
	mon.GatewayInterval = opts.gwInterval
	childOwnsSIGINT.Store(true)
	err := mon.Run(opts.cycles)
	childOwnsSIGINT.Store(false)
	if err != nil {
		fmt.Printf("%s[!] Continuous MTR Error: %v%s\n", C_RED, err, C_RESET)
		os.Exit(1)
	}
	if opts.outputFile != "" {
		absPath := resolveOutputPath(opts.outputFile)
		if err := mon.ExportContinuousMarkdown(absPath); err != nil {
			fmt.Printf("%s[!] Failed to export report: %v%s\n", C_RED, err, C_RESET)
		} else {
			fmt.Printf("%s[+] Telemetry report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
		}
	}
}

type switchCLIOptions struct {
	demoMode     bool
	vendorFilter string
	pcapFile     string
	outputFile   string
	jsonMode     bool
	timeoutSec   int
	showHelp     bool
}

func parseSwitchFlags(args []string) switchCLIOptions {
	opts := switchCLIOptions{timeoutSec: 35}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--pcap" || arg == "-f":
			if i+1 < len(args) {
				opts.pcapFile = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--pcap="):
			opts.pcapFile = strings.TrimPrefix(arg, "--pcap=")
		case arg == "-o" || arg == "--output":
			if i+1 < len(args) {
				opts.outputFile = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--output="):
			opts.outputFile = strings.TrimPrefix(arg, "--output=")
		case arg == "--json":
			opts.jsonMode = true
		case strings.HasSuffix(strings.ToLower(arg), ".pcap") || strings.HasSuffix(strings.ToLower(arg), ".pcapng") || strings.HasSuffix(strings.ToLower(arg), ".cap"):
			opts.pcapFile = arg
		case arg == "--demo" || arg == "demo":
			opts.demoMode = true
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				opts.vendorFilter = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--vendor="):
			opts.vendorFilter = strings.TrimPrefix(arg, "--vendor=")
			opts.demoMode = true
		case arg == "--help" || arg == "-h":
			opts.showHelp = true
			return opts
		default:
			if t, err := strconv.Atoi(arg); err == nil && t > 0 {
				opts.timeoutSec = t
			}
		}
	}
	return opts
}

func runSwitchCLI(args []string) {
	opts := parseSwitchFlags(args)
	if opts.showHelp {
		fmt.Println("Usage: netpulse switch [OPTIONS] [TIMEOUT_SECONDS]")
		fmt.Println("")
		fmt.Println("Options:")
		fmt.Println("  --pcap, -f <file>     Ingest and analyze a .pcap or .pcapng packet capture file")
		fmt.Println("  --demo [vendor]       Run multi-vendor switch demonstration (all, cisco, fortinet, meraki, netgear)")
		fmt.Println("  -o, --output <file>   Export Markdown switch discovery report to file")
		fmt.Println("  --json                Emit structured JSON output to stdout")
		fmt.Println("  --help, -h            Show this help message")
		return
	}

	if opts.pcapFile != "" {
		var report *switchprobe.PCAPAnalysisReport
		var err error
		if opts.jsonMode {
			report, err = switchprobe.ParsePCAPFile(opts.pcapFile)
		} else {
			fmt.Printf("[*] Ingesting and analyzing switch discovery capture: %s...\n", opts.pcapFile)
			report, err = switchprobe.RunPCAPSwitchAnalysis(opts.pcapFile, false)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] PCAP Analysis Error: %v%s\n", C_RED, err, C_RESET)
			os.Exit(1)
		}
		if opts.jsonMode {
			_ = printJSON(report)
		}
		if opts.outputFile != "" && report != nil && len(report.Neighbors) > 0 {
			absPath := resolveOutputPath(opts.outputFile)
			if err := switchprobe.ExportMarkdownReport(report.Neighbors, absPath); err != nil {
				fmt.Fprintf(os.Stderr, "%s[!] Failed to export switch report: %v%s\n", C_RED, err, C_RESET)
			} else if !opts.jsonMode {
				fmt.Printf("%s[+] Switch discovery report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
			}
		}
		return
	}

	if opts.demoMode {
		neighbors := switchprobe.GetDemoNeighbors(opts.vendorFilter)
		if opts.jsonMode {
			_ = printJSON(neighbors)
		} else {
			vendorLabel := "All Vendors"
			if opts.vendorFilter != "" {
				vendorLabel = opts.vendorFilter
			}
			fmt.Printf("[*] Running Switch Discovery Demonstration Mode (Vendor: %s)...\n", vendorLabel)
			switchprobe.DisplaySwitchReport(neighbors)
		}
		if opts.outputFile != "" {
			absPath := resolveOutputPath(opts.outputFile)
			if err := switchprobe.ExportMarkdownReport(neighbors, absPath); err != nil {
				fmt.Fprintf(os.Stderr, "%s[!] Failed to export switch report: %v%s\n", C_RED, err, C_RESET)
			} else if !opts.jsonMode {
				fmt.Printf("%s[+] Switch discovery report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
			}
		}
		return
	}

	if !opts.jsonMode {
		fmt.Printf("[*] Listening for LLDP/CDP multicast frames (%ds timeout)...\n", opts.timeoutSec)
	}
	neighbors, err := switchprobe.DiscoverNeighbors(time.Duration(opts.timeoutSec) * time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Switch Discovery Error: %v%s\n", C_RED, err, C_RESET)
		os.Exit(1)
	}
	if opts.jsonMode {
		_ = printJSON(neighbors)
	} else {
		switchprobe.DisplaySwitchReport(neighbors)
	}
	if opts.outputFile != "" && len(neighbors) > 0 {
		absPath := resolveOutputPath(opts.outputFile)
		if err := switchprobe.ExportMarkdownReport(neighbors, absPath); err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] Failed to export switch report: %v%s\n", C_RED, err, C_RESET)
		} else if !opts.jsonMode {
			fmt.Printf("%s[+] Switch discovery report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
		}
	}
}

type dnsCLIOptions struct {
	domain     string
	recordType string
	probes     int
	outputFile string
	jsonMode   bool
	showHelp   bool
}

func parseDNSFlags(args []string) dnsCLIOptions {
	opts := dnsCLIOptions{
		domain:     "google.com",
		recordType: "A",
		probes:     3,
	}
	domainSet := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			opts.showHelp = true
			return opts
		case arg == "-t" || arg == "--type":
			if i+1 < len(args) {
				opts.recordType = strings.ToUpper(args[i+1])
				i++
			}
		case strings.HasPrefix(arg, "--type="):
			opts.recordType = strings.ToUpper(strings.TrimPrefix(arg, "--type="))
		case arg == "-p" || arg == "--probes":
			if i+1 < len(args) {
				if p, err := strconv.Atoi(args[i+1]); err == nil && p > 0 {
					opts.probes = p
					i++
				}
			}
		case arg == "-o" || arg == "--output":
			if i+1 < len(args) {
				opts.outputFile = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--output="):
			opts.outputFile = strings.TrimPrefix(arg, "--output=")
		case arg == "--json":
			opts.jsonMode = true
		case !strings.HasPrefix(arg, "-"):
			if !domainSet {
				opts.domain = arg
				domainSet = true
			}
		}
	}
	return opts
}

func runDNSCLI(args []string) {
	opts := parseDNSFlags(args)
	if opts.showHelp {
		fmt.Println("Usage: netpulse dns [DOMAIN] [OPTIONS]")
		fmt.Println("")
		fmt.Println("Options:")
		fmt.Println("  -t, --type <TYPE>     DNS record type: A, AAAA, MX, TXT, CNAME (default: A)")
		fmt.Println("  -p, --probes <N>      Probe cycles per resolver (default: 3)")
		fmt.Println("  -o, --output <file>   Export Markdown DNS benchmark report to file")
		fmt.Println("  --json                Emit structured JSON output to stdout")
		fmt.Println("  --help, -h            Show this help message")
		return
	}

	if !opts.jsonMode {
		fmt.Printf("[*] Benchmarking DNS for '%s' (%s, %d probes) across local and global public resolvers...\n", opts.domain, opts.recordType, opts.probes)
	}
	results, err := dns.BenchmarkDNS(opts.domain, opts.recordType, nil, opts.probes, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] DNS Error: %v%s\n", C_RED, err, C_RESET)
		os.Exit(1)
	}
	if opts.jsonMode {
		_ = printJSON(map[string]interface{}{
			"domain":      opts.domain,
			"record_type": opts.recordType,
			"probes":      opts.probes,
			"results":     results,
		})
	} else {
		dns.DisplayDNSResults(opts.domain, opts.recordType, results)
	}
	if opts.outputFile != "" {
		absPath := resolveOutputPath(opts.outputFile)
		var hostCfg *dns.HostDNSConfig
		if len(results) > 0 {
			hostCfg = results[0].HostConfig
		}
		if err := dns.ExportMarkdownReport(opts.domain, opts.recordType, results, hostCfg, absPath); err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] Failed to export DNS report: %v%s\n", C_RED, err, C_RESET)
		} else if !opts.jsonMode {
			fmt.Printf("%s[+] DNS benchmark report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
		}
	}
}

type subnetCLIOptions struct {
	subnet     string
	outputFile string
	appendMode bool
	jsonMode   bool
	showHelp   bool
}

func parseSubnetFlags(args []string, defaultSubnet string) subnetCLIOptions {
	opts := subnetCLIOptions{subnet: defaultSubnet}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			opts.showHelp = true
			return opts
		case arg == "-o" || arg == "--output":
			if i+1 < len(args) {
				opts.outputFile = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--output="):
			opts.outputFile = strings.TrimPrefix(arg, "--output=")
		case arg == "-a" || arg == "--append":
			opts.appendMode = true
		case arg == "--json":
			opts.jsonMode = true
		case !strings.HasPrefix(arg, "-"):
			opts.subnet = arg
		}
	}
	return opts
}

func runSubnetCLI(args []string) {
	_, defaultSubnet := detectDefaultSubnet()
	opts := parseSubnetFlags(args, defaultSubnet)
	if opts.showHelp {
		fmt.Println("Usage: netpulse subnet [CIDR] [OPTIONS]")
		fmt.Println("")
		fmt.Println("Options:")
		fmt.Println("  -o, --output <file>   Export scan report to file (.md or .json)")
		fmt.Println("  -a, --append          Append Markdown output if file already exists")
		fmt.Println("  --json                Emit structured JSON to stdout (or JSON file with -o)")
		fmt.Println("  --help, -h            Show this help message")
		return
	}

	if !opts.jsonMode {
		fmt.Printf("[*] Scanning subnet %s...\n", opts.subnet)
	}
	sc := scanner.NewSubnetScanner(50)
	devices, err := sc.ScanSubnet(opts.subnet)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Scan Error: %v%s\n", C_RED, err, C_RESET)
		os.Exit(1)
	}
	if opts.jsonMode && opts.outputFile == "" {
		_ = printJSON(map[string]interface{}{
			"subnet":       opts.subnet,
			"device_count": len(devices),
			"devices":      devices,
		})
	} else {
		sc.DisplayResults(devices, opts.subnet)
	}
	if opts.outputFile != "" {
		absPath := resolveOutputPath(opts.outputFile)
		var expErr error
		if opts.jsonMode || strings.HasSuffix(strings.ToLower(absPath), ".json") {
			expErr = sc.ExportJSON(devices, opts.subnet, absPath)
		} else if opts.appendMode {
			expErr = sc.ExportMarkdownAppend(devices, opts.subnet, absPath)
		} else {
			expErr = sc.ExportMarkdown(devices, opts.subnet, absPath)
		}
		if expErr != nil {
			fmt.Fprintf(os.Stderr, "%s[!] Failed to export report: %v%s\n", C_RED, expErr, C_RESET)
		} else {
			fmt.Printf("%s[+] Report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
		}
	}
}

func runLANServicesCLI(args []string) {
	var target string
	var ntpOnly bool
	var jsonMode bool

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			fmt.Println("Usage: netpulse lanservices [TARGET_IP] [OPTIONS]")
			fmt.Println("")
			fmt.Println("Options:")
			fmt.Println("  --ntp                 Audit NTP stratum & reference clock only")
			fmt.Println("  --json                Emit structured JSON output to stdout")
			fmt.Println("  --help, -h            Show this help message")
			return
		case arg == "--ntp":
			ntpOnly = true
		case arg == "--json":
			jsonMode = true
		case !strings.HasPrefix(arg, "-"):
			target = arg
		}
	}

	candidates := lanservices.AutoDetectLANTargets()
	if target != "" {
		candidates = []string{target}
	}

	if ntpOnly {
		if jsonMode {
			var ntpRecs []*lanservices.Record
			for _, ip := range candidates {
				if rec, err := lanservices.QueryNTPServer(ip, 123, 1500*time.Millisecond); err == nil && rec != nil {
					ntpRecs = append(ntpRecs, rec)
				}
			}
			_ = printJSON(map[string]interface{}{
				"candidates": candidates,
				"ntp":        ntpRecs,
			})
			return
		}
		lanservices.DisplayNTPAudit(candidates)
		return
	}

	if len(candidates) == 0 {
		fmt.Fprintf(os.Stderr, "%s[!] No LAN targets detected. Specify an IP: netpulse lanservices 192.168.1.1%s\n", C_RED, C_RESET)
		os.Exit(1)
	}
	primary := candidates[0]
	records := lanservices.ScanHostServices(primary)
	if jsonMode {
		_ = printJSON(map[string]interface{}{
			"target":   primary,
			"services": records,
		})
		return
	}
	lanservices.DisplayHostServicesReport(primary, records)
}

func runDHCPCLI(args []string) {
	var adDomain string
	var demo bool
	var jsonMode bool

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			fmt.Println("Usage: netpulse dhcp [OPTIONS]")
			fmt.Println("")
			fmt.Println("Options:")
			fmt.Println("  --ad <domain>         Query Active Directory Domain Controller DNS SRV records")
			fmt.Println("  --demo                Show simulated DHCP and AD discovery report")
			fmt.Println("  --json                Emit structured JSON output to stdout")
			fmt.Println("  --help, -h            Show this help message")
			return
		case arg == "--demo":
			demo = true
		case arg == "--json":
			jsonMode = true
		case arg == "--ad":
			if i+1 < len(args) {
				adDomain = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--ad="):
			adDomain = strings.TrimPrefix(arg, "--ad=")
		}
	}

	if demo {
		if jsonMode {
			_ = printJSON(map[string]interface{}{
				"demo": true,
				"note": "Use live mode without --demo for host DHCP lease records",
			})
			return
		}
		dhcp.RunDemo()
		return
	}

	leases, err := dhcp.DiscoverDHCPLeases()
	var dcs []dhcp.Record
	var errAD error
	if adDomain != "" {
		dcs, errAD = dhcp.DiscoverADDomainControllers(adDomain)
	}

	if jsonMode {
		payload := map[string]interface{}{
			"leases": leases,
		}
		if err != nil {
			payload["dhcp_error"] = err.Error()
		}
		if adDomain != "" {
			payload["ad_domain"] = adDomain
			payload["domain_controllers"] = dcs
			if errAD != nil {
				payload["ad_error"] = errAD.Error()
			}
		}
		_ = printJSON(payload)
		return
	}

	if err != nil {
		fmt.Printf("%s[!] DHCP Discovery Error: %v%s\n", C_RED, err, C_RESET)
	} else {
		dhcp.DisplayDHCPReport(leases, nil)
	}

	if adDomain != "" {
		if errAD != nil && len(dcs) == 0 {
			fmt.Printf("%s[!] AD SRV Lookup: %v%s\n", C_YELLOW, errAD, C_RESET)
		}
		dhcp.DisplayADReport(adDomain, dcs, true)
	}
}

func runSecurityCLI(args []string) {
	var target string
	var demo bool
	var jsonMode bool

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			fmt.Println("Usage: netpulse security [TARGET_IP | CIDR] [OPTIONS]")
			fmt.Println("")
			fmt.Println("Options:")
			fmt.Println("  --demo                Show simulated client security exposure scorecard")
			fmt.Println("  --json                Emit structured JSON output to stdout")
			fmt.Println("  --help, -h            Show this help message")
			return
		case arg == "--demo":
			demo = true
		case arg == "--json":
			jsonMode = true
		case !strings.HasPrefix(arg, "-"):
			target = arg
		}
	}

	if demo {
		if jsonMode {
			_ = printJSON(map[string]interface{}{
				"demo": true,
				"note": "Use live mode with an IP or CIDR for JSON security audit findings",
			})
			return
		}
		audit.RunSecuritySimulation()
		return
	}

	if target == "" {
		_, target = detectDefaultSubnet()
	}

	if strings.Contains(target, "/") {
		if !jsonMode {
			fmt.Printf("[*] Running Client Security Port & Banner Audit on %s...\n", target)
		}
		results, err := audit.AuditSubnet(target, 40)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] Security Audit Error: %v%s\n", C_RED, err, C_RESET)
			os.Exit(1)
		}
		if jsonMode {
			_ = printJSON(map[string]interface{}{
				"target":  target,
				"results": results,
			})
			return
		}
		audit.DisplaySecurityScorecard(results)
	} else {
		if !jsonMode {
			fmt.Printf("[*] Probing exposed client services & banners on %s...\n", target)
		}
		findings, err := audit.ProbeHostSecurity(target, 600*time.Millisecond)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] Security Probe Error: %v%s\n", C_RED, err, C_RESET)
			os.Exit(1)
		}
		if jsonMode {
			_ = printJSON(map[string]interface{}{
				"target":   target,
				"findings": findings,
			})
			return
		}
		if len(findings) == 0 {
			audit.DisplaySecurityScorecard(nil)
		} else {
			audit.DisplaySecurityScorecard(map[string]audit.DeviceResult{
				target: {IP: target, Hostname: target, Findings: findings},
			})
		}
	}
}

func runNetMapCLI(args []string) {
	adapter, subnet := detectDefaultSubnet()
	var outputFile string
	var jsonMode bool

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			fmt.Println("Usage: netpulse netmap [CIDR] [OPTIONS]")
			fmt.Println("")
			fmt.Println("Options:")
			fmt.Println("  -o, --output <file>   Export network topology map (.md or .json)")
			fmt.Println("  --json                Emit structured JSON to stdout (or JSON file with -o)")
			fmt.Println("  --help, -h            Show this help message")
			return
		case arg == "-o" || arg == "--output":
			if i+1 < len(args) {
				outputFile = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--output="):
			outputFile = strings.TrimPrefix(arg, "--output=")
		case arg == "--json":
			jsonMode = true
		case !strings.HasPrefix(arg, "-"):
			subnet = arg
		}
	}

	gw := netutil.DetectDefaultGateway()
	if gw == "" {
		gw = adapter.Gateway
	}

	if !jsonMode {
		fmt.Printf("[*] Generating Network Topology & Security Map for %s...\n", subnet)
	}
	devices, err := netmap.ScanSubnet(subnet)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Network Map Error: %v%s\n", C_RED, err, C_RESET)
		os.Exit(1)
	}
	if jsonMode && outputFile == "" {
		_ = printJSON(map[string]interface{}{
			"subnet":  subnet,
			"gateway": gw,
			"devices": devices,
		})
		return
	}
	if !jsonMode {
		fmt.Println()
		fmt.Println(netmap.RenderNetworkMap(devices, gw, subnet))
	}

	if outputFile != "" {
		absPath := resolveOutputPath(outputFile)
		var expErr error
		if jsonMode || strings.HasSuffix(strings.ToLower(absPath), ".json") {
			expErr = netmap.ExportJSON(devices, gw, subnet, absPath)
		} else {
			expErr = netmap.ExportMarkdown(devices, gw, subnet, absPath)
		}
		if expErr != nil {
			fmt.Fprintf(os.Stderr, "%s[!] Failed to export topology map: %v%s\n", C_RED, expErr, C_RESET)
		} else if !jsonMode {
			fmt.Printf("%s[+] Topology map exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
		}
	}
}

type auditCLIOptions struct {
	target     string
	subnet     string
	demo       bool
	jsonMode   bool
	outputFile string
	showHelp   bool
}

func parseAuditFlags(args []string, defaultSubnet string) auditCLIOptions {
	opts := auditCLIOptions{
		target: "1.1.1.1",
		subnet: defaultSubnet,
	}
	targetSet := false
	subnetSet := false
	outputSet := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			opts.showHelp = true
			return opts
		case arg == "--demo":
			opts.demo = true
		case arg == "--json":
			opts.jsonMode = true
		case arg == "-o" || arg == "--output":
			if i+1 < len(args) {
				opts.outputFile = args[i+1]
				outputSet = true
				i++
			}
		case strings.HasPrefix(arg, "--output="):
			opts.outputFile = strings.TrimPrefix(arg, "--output=")
			outputSet = true
		case !strings.HasPrefix(arg, "-"):
			if !targetSet {
				opts.target = arg
				targetSet = true
			} else if !subnetSet {
				opts.subnet = arg
				subnetSet = true
			}
		}
	}

	// Only default to site_audit_report.md for live non-JSON runs;
	// never clobber a real site_audit_report.md during --demo or --json unless -o is explicitly given.
	if !outputSet && !opts.demo && !opts.jsonMode {
		opts.outputFile = "site_audit_report.md"
	}
	return opts
}

func runAuditCLI(args []string) {
	_, defaultSubnet := detectDefaultSubnet()
	opts := parseAuditFlags(args, defaultSubnet)
	if opts.showHelp {
		fmt.Println("Usage: netpulse audit [TARGET] [CIDR] [OPTIONS]")
		fmt.Println("")
		fmt.Println("Options:")
		fmt.Println("  --demo                Run simulated executive site audit scorecard (does not overwrite site_audit_report.md unless -o is set)")
		fmt.Println("  -o, --output <file>   Output Markdown report path (default for live runs: site_audit_report.md)")
		fmt.Println("  --json                Emit structured JSON output to stdout")
		fmt.Println("  --help, -h            Show this help message")
		return
	}

	if !opts.jsonMode {
		if opts.demo {
			fmt.Println("[*] Executing Simulated Unified Site Audit...")
		} else {
			fmt.Printf("[*] Executing Unified Site Audit concurrently across WAN (%s) and Subnet (%s)...\n", opts.target, opts.subnet)
		}
	}
	result, err := audit.RunSiteAudit(opts.target, opts.subnet, opts.demo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Site Audit Error: %v%s\n", C_RED, err, C_RESET)
		os.Exit(1)
	}
	if opts.jsonMode {
		_ = printJSON(result)
	} else {
		printSiteAuditSummary(result)
	}

	if opts.outputFile != "" {
		absPath := resolveOutputPath(opts.outputFile)
		if errExp := audit.ExportSiteAuditMarkdown(result, absPath); errExp != nil {
			fmt.Fprintf(os.Stderr, "%s[!] Failed to export report: %v%s\n", C_RED, errExp, C_RESET)
		} else if !opts.jsonMode {
			fmt.Printf("%s[+] Full Report exported to: %s%s\n", C_GREEN+C_BOLD, absPath, C_RESET)
		}
	}
}

func runSSHCLI(args []string) {
	if len(args) == 0 {
		runSSHMenu()
		return
	}

	sub := strings.ToLower(args[0])
	switch sub {
	case "--help", "-h", "help":
		fmt.Println("Usage: netpulse ssh [SUBCOMMAND] [OPTIONS]")
		fmt.Println("")
		fmt.Println("Subcommands:")
		fmt.Println("  (no args)                                Launch interactive SSH Fleet Manager menu")
		fmt.Println("  list [--json]                            List saved SSH inventory devices")
		fmt.Println("  connect <name|id|ip|user@host>           Open direct interactive SSH session")
		fmt.Println("  exec <target|all> [-t <sec>] [--json] <cmd...>  Execute commands across matching hosts")
		fmt.Println("  known-hosts [list | remove <host>] [--json]     Inspect or remove trusted TOFU host keys")
		return

	case "list", "ls":
		jsonMode := false
		for _, a := range args[1:] {
			if a == "--json" {
				jsonMode = true
			}
		}
		inv, err := ssh.NewInventoryManager("")
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] Failed to load SSH inventory: %v%s\n", C_RED, err, C_RESET)
			os.Exit(1)
		}
		devices := inv.Query(nil, nil, nil, nil, "name", true)
		if jsonMode {
			_ = printJSON(devices)
			return
		}
		ssh.DisplayDevicesTable(devices, "Configured SSH Devices & Sessions")
		return

	case "connect", "conn":
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "%s[!] Usage: netpulse ssh connect <name|id|ip|user@host>%s\n", C_RED, C_RESET)
			os.Exit(1)
		}
		inv, _ := ssh.NewInventoryManager("")
		logger, _ := ssh.NewSessionLogger("")
		if err := ssh.ConnectByIdentifier(inv, logger, args[1], stdinReader); err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] SSH connection failed: %v%s\n", C_RED, err, C_RESET)
			os.Exit(1)
		}
		return

	case "exec", "run":
		var targetExpr string
		var cmds []string
		timeoutSec := 20.0
		jsonMode := false
		rest := args[1:]
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--json":
				jsonMode = true
			case a == "-t" || a == "--timeout":
				if i+1 < len(rest) {
					if f, err := strconv.ParseFloat(rest[i+1], 64); err == nil && f > 0 {
						timeoutSec = f
						i++
					}
				}
			case targetExpr == "" && !strings.HasPrefix(a, "-"):
				targetExpr = a
			default:
				cmds = append(cmds, a)
			}
		}
		if targetExpr == "" || len(cmds) == 0 {
			fmt.Fprintf(os.Stderr, "%s[!] Usage: netpulse ssh exec <target|all> [-t <sec>] [--json] <cmd...>%s\n", C_RED, C_RESET)
			os.Exit(1)
		}
		inv, _ := ssh.NewInventoryManager("")
		logger, _ := ssh.NewSessionLogger("")
		if err := ssh.ExecCLI(inv, logger, targetExpr, cmds, timeoutSec, jsonMode, stdinReader); err != nil {
			if !jsonMode {
				fmt.Fprintf(os.Stderr, "%s[!] %v%s\n", C_RED, err, C_RESET)
			}
			os.Exit(1)
		}
		return

	case "known-hosts", "knownhosts", "hosts":
		policy := ssh.NewNetPulseHostKeyPolicy("")
		jsonMode := false
		action := "list"
		removeTarget := ""
		for i := 1; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "--json":
				jsonMode = true
			case a == "remove" || a == "rm" || a == "delete":
				action = "remove"
				if i+1 < len(args) {
					removeTarget = args[i+1]
					i++
				}
			case a == "list" || a == "ls":
				action = "list"
			}
		}
		if action == "remove" {
			if removeTarget == "" {
				fmt.Fprintf(os.Stderr, "%s[!] Usage: netpulse ssh known-hosts remove <host|ip>%s\n", C_RED, C_RESET)
				os.Exit(1)
			}
			removed, err := policy.RemoveTrustedHost(removeTarget)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s[!] Failed to remove host key: %v%s\n", C_RED, err, C_RESET)
				os.Exit(1)
			}
			if jsonMode {
				_ = printJSON(map[string]interface{}{"target": removeTarget, "removed": removed})
			} else {
				fmt.Printf("[+] Removed %d trusted host key entry(s) for '%s'.\n", removed, removeTarget)
			}
			return
		}
		entries, err := policy.ListTrustedHosts()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] Failed to list known_hosts: %v%s\n", C_RED, err, C_RESET)
			os.Exit(1)
		}
		if jsonMode {
			_ = printJSON(entries)
			return
		}
		fmt.Printf("\n=== Trusted SSH Host Keys (%s) ===\n", policy.Path())
		if len(entries) == 0 {
			fmt.Println("  (No trusted SSH host keys recorded yet)")
			return
		}
		for i, e := range entries {
			fmt.Printf("  %2d) %-28s %-18s %s\n", i+1, strings.Join(e.Hosts, ","), e.KeyType, e.Fingerprint)
		}
		return

	default:
		// Shorthand: `netpulse ssh <host|name>` connects directly
		inv, _ := ssh.NewInventoryManager("")
		logger, _ := ssh.NewSessionLogger("")
		if err := ssh.ConnectByIdentifier(inv, logger, args[0], stdinReader); err != nil {
			fmt.Fprintf(os.Stderr, "%s[!] SSH connection failed: %v%s\n", C_RED, err, C_RESET)
			os.Exit(1)
		}
	}
}

func runSSHMenu() {
	inv, err := ssh.NewInventoryManager("")
	if err != nil {
		fmt.Printf("%s[!] Failed to initialize SSH inventory: %v%s\n", C_RED, err, C_RESET)
		_, _ = readInput("\nPress Enter to return to Main Menu...")
		return
	}
	logger, errLog := ssh.NewSessionLogger("")
	if errLog != nil {
		fmt.Printf("%s[!] Warning: could not initialize SSH session logger: %v%s\n", C_YELLOW, errLog, C_RESET)
	}
	detector := &ssh.SSHProtocolDetector{}
	hostKeyPolicy := ssh.NewNetPulseHostKeyPolicy("")

	logDirLabel := "~/NetPulse_Session_Logs"
	if logger != nil && logger.BaseDir != "" {
		logDirLabel = logger.BaseDir
	}

	for {
		banner()
		fmt.Println("NetPulse SSH: Fleet Session Manager & Multi-Device Deployment")
		if session.Count() > 0 {
			fmt.Printf("0) %s📌 Pinned Background Sessions (%d active) [or press 'p']%s\n", C_MAGENTA+C_BOLD, session.Count(), C_RESET)
		}
		vaultStatus := "Not Initialized"
		if ssh.DefaultVault.HasVault() {
			if ssh.DefaultVault.IsUnlocked() {
				vaultStatus = fmt.Sprintf("%sUNLOCKED (%d saved)%s", C_GREEN, len(ssh.DefaultVault.ListCredentialKeys()), C_RESET)
			} else {
				vaultStatus = fmt.Sprintf("%sLOCKED (AES-256-GCM)%s", C_YELLOW, C_RESET)
			}
		}
		fmt.Println("1) List Known Equipment & Connect (Select from Inventory)")
		fmt.Println("2) Quick Add Single Host / Device to Inventory")
		fmt.Println("3) Edit or Delete Saved Inventory Device")
		fmt.Println("4) Import / Export Equipment & Saved Sessions (CSV)")
		fmt.Println("5) SSH Protocol Diagnostics & Legacy Compatibility Tuning")
		fmt.Printf("6) View Captured Session Logs (%s)\n", logDirLabel)
		fmt.Printf("7) Manage Encrypted Password Vault [%s]\n", vaultStatus)
		fmt.Println("8) Run Script (.txt / Paste) Across Selected SSH Sessions")
		fmt.Println("9) Manage Trusted SSH Host Keys (known_hosts)")
		fmt.Println("10) Back to Main Menu")

		choice, ok := readInput("Choose SSH option [1-10, default 1]: ")
		if !ok || choice == "10" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "back") {
			return
		}
		if choice == "0" || strings.EqualFold(choice, "p") {
			childOwnsSIGINT.Store(true)
			session.InteractiveMenu(stdinReader)
			childOwnsSIGINT.Store(false)
			resetStdinReader()
			continue
		}
		if choice == "" {
			choice = "1"
		}

		switch choice {
		case "1":
			ssh.InteractiveSelectAndConnect(inv, logger, stdinReader)
			resetStdinReader()
		case "2":
			ssh.InteractiveAddDevice(inv, stdinReader)
			resetStdinReader()
		case "3":
			ssh.InteractiveEditOrDeleteDevice(inv, stdinReader)
			resetStdinReader()
		case "4":
			ssh.InteractiveImportExportCSV(inv, stdinReader)
			resetStdinReader()
		case "5":
			ssh.InteractiveProtocolDiagnostics(detector, stdinReader)
			resetStdinReader()
		case "6":
			if logger == nil {
				fmt.Printf("%s[!] Session logger is unavailable.%s\n", C_RED, C_RESET)
			} else {
				ssh.InteractiveListLogs(logger)
			}
			resetStdinReader()
		case "7":
			ssh.InteractiveManageVault(inv, stdinReader)
			resetStdinReader()
		case "8":
			ssh.InteractiveRunScript(inv, logger, stdinReader)
			resetStdinReader()
		case "9":
			ssh.InteractiveManageKnownHosts(hostKeyPolicy, stdinReader)
			resetStdinReader()
		default:
			fmt.Println("Invalid selection. Please try again.")
		}
	}
}
