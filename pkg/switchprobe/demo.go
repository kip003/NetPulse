package switchprobe

import (
	"fmt"
	"strings"
	"time"
)

// GetDemoNeighbors generates representative multi-vendor switch discovery records
// for testing and demonstration when the host is not physically plugged into a managed switchport.
func GetDemoNeighbors(vendorFilter string) []*SwitchNeighbor {
	filter := strings.ToLower(strings.TrimSpace(vendorFilter))

	var all []*SwitchNeighbor

	// 1. Cisco Catalyst / SG300
	cisco := &SwitchNeighbor{
		Protocol:     "LLDP + CDP",
		Interface:    "eth0",
		ChassisID:    "70:6b:b9:37:7e:7b",
		SysName:      "SW-CORE-01.corp",
		PortID:       "GigabitEthernet1/0/24",
		PortName:     "Port 24 (GigabitEthernet1/0/24)",
		PortDesc:     "Uplink to Conference Room AP",
		Model:        "Cisco Catalyst 3850-24P",
		SysDesc:      "Cisco IOS Software, C3850 Software (CAT3K_CAA-UNIVERSALK9-M), Version 16.12.5b, RELEASE SOFTWARE (fc1)",
		MgmtIP:       "192.168.80.2",
		Vlan:         10,
		Capabilities: "Bridge/Switch, Router, IGMP Snooping",
		Duplex:       "Full",
		TTL:          180,
	}

	// 2. Fortinet FortiSwitch
	fortinet := &SwitchNeighbor{
		Protocol:     "LLDP",
		Interface:    "eth0",
		ChassisID:    "70:4c:a5:e1:20:98",
		SysName:      "FSW148F-IDF-FL2",
		PortID:       "port12",
		PortName:     "Port 12 (port12 - GigabitEthernet)",
		PortDesc:     "Office Wall Jack #204",
		Model:        "Fortinet FortiSwitch-148F-POE",
		SysDesc:      "FortiSwitch-148F v7.2.4,build0491,230308 (GA)",
		MgmtIP:       "192.168.80.5",
		Vlan:         20,
		Capabilities: "Bridge/Switch, Repeater",
		Duplex:       "Full",
		TTL:          120,
	}

	// 3. Cisco Meraki Cloud Switch
	meraki := &SwitchNeighbor{
		Protocol:     "LLDP + CDP",
		Interface:    "eth0",
		ChassisID:    "00:18:0a:33:44:55",
		SysName:      "Meraki-MS225-Distribution",
		PortID:       "Port 48",
		PortName:     "Port 48 (GigabitEthernet)",
		PortDesc:     "Server Rack Access Trunk",
		Model:        "Cisco Meraki MS225-48FP Cloud Managed Switch",
		SysDesc:      "Meraki MS225-48FP Switch - MS 15.21.1",
		MgmtIP:       "192.168.80.15",
		Vlan:         1,
		Capabilities: "Bridge/Switch",
		Duplex:       "Full",
		TTL:          120,
	}

	// 4. Netgear ProSAFE M4300
	netgear := &SwitchNeighbor{
		Protocol:     "LLDP",
		Interface:    "eth0",
		ChassisID:    "28:80:88:12:34:56",
		SysName:      "NETGEAR-M4300-ServerStack",
		PortID:       "1/0/8",
		PortName:     "Port 8 (1/0/8 - GigabitEthernet)",
		PortDesc:     "Host Proxmox Node 01",
		Model:        "Netgear M4300-28G ProSAFE",
		SysDesc:      "Netgear ProSAFE M4300 FASTPATH Software 12.0.17.11",
		MgmtIP:       "192.168.80.3",
		Vlan:         100,
		Capabilities: "Bridge/Switch, Router",
		Duplex:       "Full",
		TTL:          120,
	}

	all = append(all, cisco, fortinet, meraki, netgear)

	if filter == "" || filter == "all" {
		return all
	}

	var filtered []*SwitchNeighbor
	for _, n := range all {
		combined := strings.ToLower(n.Model + " " + n.SysName + " " + n.SysDesc)
		if strings.Contains(combined, filter) {
			filtered = append(filtered, n)
		}
	}

	if len(filtered) == 0 {
		return all
	}
	return filtered
}

// RunSwitchDemo displays simulated switch discovery results with optional Markdown report export.
func RunSwitchDemo(vendorFilter string, exportMarkdown ...bool) {
	neighbors := GetDemoNeighbors(vendorFilter)
	DisplaySwitchReport(neighbors)

	if len(exportMarkdown) > 0 && exportMarkdown[0] {
		reportPath := fmt.Sprintf("netpulse_switch_demo_report_%s.md", time.Now().Format("20060102_150405"))
		if err := ExportMarkdownReport(neighbors, reportPath); err == nil {
			fmt.Printf("%s[+] Simulated multi-vendor switch report exported to: %s%s\n", C_GREEN, reportPath, C_RESET)
		}
	}
}
