package netmap

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netpulse/pkg/scanner"
)

type Device struct {
	IP         string    `json:"ip"`
	Hostname   string    `json:"hostname,omitempty"`
	Vendor     string    `json:"vendor,omitempty"`
	Role       string    `json:"role"`
	RiskRating string    `json:"risk_rating"`
	Services   []Service `json:"services"`
}

type Service struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Service string `json:"service"`
	Risk    string `json:"risk"`
	Desc    string `json:"desc,omitempty"`
}

type NetworkMap struct {
	Tool         string   `json:"tool"`
	Module       string   `json:"module"`
	Timestamp    string   `json:"timestamp"`
	Subnet       string   `json:"subnet"`
	Gateway      string   `json:"gateway"`
	TotalDevices int      `json:"total_devices"`
	Devices      []Device `json:"devices"`
}

func ScanSubnet(subnet string) ([]Device, error) {
	scannerObj := scanner.NewSubnetScanner(40)
	rawDevices, err := scannerObj.ScanSubnet(subnet)
	if err != nil {
		return nil, err
	}
	devices := make([]Device, 0, len(rawDevices))
	for _, d := range rawDevices {
		var services []Service
		for _, s := range d.Services {
			services = append(services, Service{
				Port:    s.Port,
				Proto:   s.Proto,
				Service: s.Service,
				Risk:    s.Risk,
				Desc:    s.Desc,
			})
		}
		devices = append(devices, Device{
			IP:         d.IP,
			Hostname:   d.Hostname,
			Vendor:     d.Vendor,
			Role:       d.Role,
			RiskRating: d.RiskRating,
			Services:   services,
		})
	}
	return devices, nil
}

func RenderNetworkMap(devices []Device, gatewayIP, subnetCIDR string) string {
	cleanCount := 0
	highRiskCount := 0
	medRiskCount := 0

	for _, d := range devices {
		switch d.RiskRating {
		case "HIGH":
			highRiskCount++
		case "MEDIUM":
			medRiskCount++
		default:
			cleanCount++
		}
	}

	lines := []string{
		"# NetPulse Network Topology & Security Map",
		fmt.Sprintf("- **Generated:** %s", time.Now().Format("2006-01-02 15:04:05")),
		fmt.Sprintf("- **Subnet:** %s", subnetCIDR),
		fmt.Sprintf("- **Gateway:** %s", gatewayIP),
		fmt.Sprintf("- **Total Devices Discovered:** %d", len(devices)),
		fmt.Sprintf("- **Clean / Low Risk:** %d", cleanCount),
		fmt.Sprintf("- **Medium Risk:** %d", medRiskCount),
		fmt.Sprintf("- **High Risk:** %d", highRiskCount),
		"",
		"## Device Inventory & Service Matrix",
		"",
		"| IP Address | Hostname | Role | Vendor | Risk | Exposed Services |",
		"|:---|:---|:---|:---|:---:|:---|",
	}

	for _, d := range devices {
		var srvList []string
		for _, s := range d.Services {
			srvList = append(srvList, fmt.Sprintf("%d/%s (%s)", s.Port, s.Proto, s.Service))
		}
		servicesStr := strings.Join(srvList, ", ")
		if servicesStr == "" {
			servicesStr = "None detected"
		}
		lines = append(lines, fmt.Sprintf("| `%s` | %s | %s | %s | %s | %s |",
			d.IP, d.Hostname, d.Role, d.Vendor, d.RiskRating, servicesStr))
	}

	return strings.Join(lines, "\n")
}

func ExportMarkdown(devices []Device, gatewayIP, subnetCIDR, outputPath string) error {
	content := RenderNetworkMap(devices, gatewayIP, subnetCIDR)
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(outputPath, []byte(content), 0o644)
}

func ExportJSON(devices []Device, gatewayIP, subnetCIDR, outputPath string) error {
	netMap := NetworkMap{
		Tool:         "NetPulse",
		Module:       "NetworkMap",
		Timestamp:    time.Now().Format(time.RFC3339),
		Subnet:       subnetCIDR,
		Gateway:      gatewayIP,
		TotalDevices: len(devices),
		Devices:      devices,
	}
	data, err := json.MarshalIndent(netMap, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(outputPath, data, 0o644)
}
