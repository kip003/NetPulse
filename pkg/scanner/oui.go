package scanner

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// OUIRecord stores manufacturer and hardware classification for a 24-bit IEEE OUI prefix.
type OUIRecord struct {
	Vendor   string
	Category string
}

var (
	sysOUIOnce sync.Once
	sysOUIMap  map[string]string

	// builtinOUIMap provides an instant, dependency-free IEEE OUI database for major
	// enterprise networking, virtualization, server, PC, mobile, and IoT hardware vendors.
	builtinOUIMap = map[string]OUIRecord{
		// Virtualization & Hypervisors
		"005056": {"VMware", "Virtual Machine (VMware)"},
		"000C29": {"VMware", "Virtual Machine (VMware)"},
		"000569": {"VMware", "Virtual Machine (VMware)"},
		"001C14": {"VMware", "Virtual Machine (VMware)"},
		"00155D": {"Microsoft Hyper-V", "Virtual Machine (Hyper-V)"},
		"080027": {"Oracle VirtualBox", "Virtual Machine (VirtualBox)"},
		"525400": {"QEMU / KVM", "Virtual Machine (KVM/QEMU)"},
		"BC2411": {"Proxmox Server Solutions", "Virtual Machine (Proxmox)"},
		"00163E": {"Xen Source / Citrix", "Virtual Machine (Xen)"},
		"001C42": {"Parallels", "Virtual Machine (Parallels)"},

		// Cisco Systems & Meraki
		"00000C": {"Cisco Systems", "Network Switch / Router"},
		"000142": {"Cisco Systems", "Network Switch / Router"},
		"000143": {"Cisco Systems", "Network Switch / Router"},
		"000164": {"Cisco Systems", "Network Switch / Router"},
		"000196": {"Cisco Systems", "Network Switch / Router"},
		"000197": {"Cisco Systems", "Network Switch / Router"},
		"0001C7": {"Cisco Systems", "Network Switch / Router"},
		"0001C9": {"Cisco Systems", "Network Switch / Router"},
		"0002B9": {"Cisco Systems", "Network Switch / Router"},
		"0003E3": {"Cisco Systems", "Network Switch / Router"},
		"00044D": {"Cisco Systems", "Network Switch / Router"},
		"000BBE": {"Cisco Systems", "Network Switch / Router"},
		"00127F": {"Cisco Systems", "Network Switch / Router"},
		"001E13": {"Cisco Systems", "Network Switch / Router"},
		"0024C4": {"Cisco Systems", "Network Switch / Router"},
		"58AC78": {"Cisco Systems", "Network Switch / Router"},
		"F872EA": {"Cisco Systems", "Network Switch / Router"},
		"00180A": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"00841E": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"08F1B3": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"0C7BC8": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"0C8DDB": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"149F43": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"2C3F0B": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"3456FE": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"388479": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"4CC8A1": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"683A1E": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"684992": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"6C7F0C": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"6CC3B2": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"6CDEA9": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"6CEFBD": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"881544": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"8C8881": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"981888": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"9CE330": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"A8469D": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"AC17C8": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"ACD31D": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"B4DF91": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"B80756": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"B8AB61": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"B8B4C9": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"BC3340": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"BCB1D3": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"BCDB09": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"C414A2": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"C48BA3": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"C4D666": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"CC03D9": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"CC6E2A": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"CC9C3E": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"E0553D": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"E0CBBC": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"E0D3B4": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"E455A8": {"Cisco Meraki", "Cloud-Managed Network Appliance"},
		"F89E28": {"Cisco Meraki", "Cloud-Managed Network Appliance"},

		// Ubiquiti / UniFi
		"00156D": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"002722": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"0418D6": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"0CEA14": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"18E829": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"1C6A1B": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"245A4C": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"24A43C": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"28704E": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"44D9E7": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"602232": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"687251": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"68D79A": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"70A741": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"7483C2": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"74ACB9": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"784558": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"788A20": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"802AA8": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"847848": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"942A6F": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"9C05D6": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"AC8BA9": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"B4FBE4": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"D021F9": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"D8B370": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"DC9FDB": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"E063DA": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"E43883": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"F09FC2": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"F492BF": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"F4E2C6": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"FC51A4": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},
		"FCECDA": {"Ubiquiti Inc.", "Network / UniFi Infrastructure"},

		// MikroTik (RouterBOARD / Routerboard.com)
		"000C42": {"MikroTik", "Gateway / RouterOS Appliance"},
		"085531": {"MikroTik", "Gateway / RouterOS Appliance"},
		"18FD74": {"MikroTik", "Gateway / RouterOS Appliance"},
		"2CC81B": {"MikroTik", "Gateway / RouterOS Appliance"},
		"488F5A": {"MikroTik", "Gateway / RouterOS Appliance"},
		"48A98A": {"MikroTik", "Gateway / RouterOS Appliance"},
		"4C5E0C": {"MikroTik", "Gateway / RouterOS Appliance"},
		"64D154": {"MikroTik", "Gateway / RouterOS Appliance"},
		"6C3B6B": {"MikroTik", "Gateway / RouterOS Appliance"},
		"744D28": {"MikroTik", "Gateway / RouterOS Appliance"},
		"789A18": {"MikroTik", "Gateway / RouterOS Appliance"},
		"B869F4": {"MikroTik", "Gateway / RouterOS Appliance"},
		"C4AD34": {"MikroTik", "Gateway / RouterOS Appliance"},
		"CC2DE0": {"MikroTik", "Gateway / RouterOS Appliance"},
		"D401C3": {"MikroTik", "Gateway / RouterOS Appliance"},
		"D4CA6D": {"MikroTik", "Gateway / RouterOS Appliance"},
		"DC2C6E": {"MikroTik", "Gateway / RouterOS Appliance"},
		"E48D8C": {"MikroTik", "Gateway / RouterOS Appliance"},
		"F41E57": {"MikroTik", "Gateway / RouterOS Appliance"},

		// Fortinet (FortiGate / FortiSwitch / FortiAP)
		"00090F": {"Fortinet", "Firewall / Security Appliance"},
		"000CE6": {"Fortinet", "Firewall / Security Appliance"},
		"0401A1": {"Fortinet", "Firewall / Security Appliance"},
		"04D590": {"Fortinet", "Firewall / Security Appliance"},
		"085B0E": {"Fortinet", "Firewall / Security Appliance"},
		"38C0EA": {"Fortinet", "Firewall / Security Appliance"},
		"483A02": {"Fortinet", "Firewall / Security Appliance"},
		"704CA5": {"Fortinet", "Firewall / Security Appliance"},
		"7478A6": {"Fortinet", "Firewall / Security Appliance"},
		"7818EC": {"Fortinet", "Firewall / Security Appliance"},
		"80802C": {"Fortinet", "Firewall / Security Appliance"},
		"84398F": {"Fortinet", "Firewall / Security Appliance"},
		"906CAC": {"Fortinet", "Firewall / Security Appliance"},
		"94F392": {"Fortinet", "Firewall / Security Appliance"},
		"94FF3C": {"Fortinet", "Firewall / Security Appliance"},
		"AC712E": {"Fortinet", "Firewall / Security Appliance"},
		"D476A0": {"Fortinet", "Firewall / Security Appliance"},
		"E023FF": {"Fortinet", "Firewall / Security Appliance"},
		"E81CBA": {"Fortinet", "Firewall / Security Appliance"},
		"E8EDD6": {"Fortinet", "Firewall / Security Appliance"},

		// Palo Alto Networks
		"001B17": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"00869C": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"04472A": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"080342": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"08306B": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"08661F": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"240B0A": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"34E5EC": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"3CFA30": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"58493B": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"58769C": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"5C58E6": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"60152B": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"647CE8": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"786D94": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"7C89C1": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"7CC025": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"84D412": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"8C367A": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"945641": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"A427A5": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"B40C25": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"C42456": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"C829C8": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"CC38D0": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"D41D71": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"D49CF4": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"D4F4BE": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"DC0E96": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"E4A749": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"E8986D": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"EC6881": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"F4D58A": {"Palo Alto Networks", "Firewall / Security Appliance"},
		"FC101A": {"Palo Alto Networks", "Firewall / Security Appliance"},

		// SonicWall, WatchGuard, Sophos, Check Point
		"0006B1": {"SonicWall", "Firewall / Security Appliance"},
		"0017C5": {"SonicWall", "Firewall / Security Appliance"},
		"18B169": {"SonicWall", "Firewall / Security Appliance"},
		"18C241": {"SonicWall", "Firewall / Security Appliance"},
		"2CB8ED": {"SonicWall", "Firewall / Security Appliance"},
		"C0EAE4": {"SonicWall", "Firewall / Security Appliance"},
		"000121": {"WatchGuard Technologies", "Firewall / Security Appliance"},
		"00907F": {"WatchGuard Technologies", "Firewall / Security Appliance"},
		"001A8C": {"Sophos Ltd", "Firewall / Security Appliance"},
		"7C5A1C": {"Sophos Ltd", "Firewall / Security Appliance"},
		"A89162": {"Sophos Ltd", "Firewall / Security Appliance"},
		"C84F86": {"Sophos Ltd", "Firewall / Security Appliance"},
		"0012C1": {"Check Point Software", "Firewall / Security Appliance"},
		"001C7F": {"Check Point Software", "Firewall / Security Appliance"},
		"00A08E": {"Check Point Software", "Firewall / Security Appliance"},

		// Juniper, Arista, F5 Networks, Infoblox, Extreme, Brocade
		"009069": {"Juniper Networks", "Network Switch / Router"},
		"28C0DA": {"Juniper Networks", "Network Switch / Router"},
		"54E032": {"Juniper Networks", "Network Switch / Router"},
		"84B59C": {"Juniper Networks", "Network Switch / Router"},
		"001C73": {"Arista Networks", "Data Center Switch"},
		"28993A": {"Arista Networks", "Data Center Switch"},
		"28E71D": {"Arista Networks", "Data Center Switch"},
		"2CDDE9": {"Arista Networks", "Data Center Switch"},
		"30862D": {"Arista Networks", "Data Center Switch"},
		"3838A6": {"Arista Networks", "Data Center Switch"},
		"444CA8": {"Arista Networks", "Data Center Switch"},
		"5C16C7": {"Arista Networks", "Data Center Switch"},
		"606B5B": {"Arista Networks", "Data Center Switch"},
		"688BF4": {"Arista Networks", "Data Center Switch"},
		"68BF6C": {"Arista Networks", "Data Center Switch"},
		"7483EF": {"Arista Networks", "Data Center Switch"},
		"948ED3": {"Arista Networks", "Data Center Switch"},
		"985D82": {"Arista Networks", "Data Center Switch"},
		"9C69ED": {"Arista Networks", "Data Center Switch"},
		"A43F68": {"Arista Networks", "Data Center Switch"},
		"AC3D94": {"Arista Networks", "Data Center Switch"},
		"B492FE": {"Arista Networks", "Data Center Switch"},
		"C06911": {"Arista Networks", "Data Center Switch"},
		"C0D682": {"Arista Networks", "Data Center Switch"},
		"C4CA2B": {"Arista Networks", "Data Center Switch"},
		"CC1AA3": {"Arista Networks", "Data Center Switch"},
		"D4AFF7": {"Arista Networks", "Data Center Switch"},
		"E01CA7": {"Arista Networks", "Data Center Switch"},
		"E47876": {"Arista Networks", "Data Center Switch"},
		"E8AEC5": {"Arista Networks", "Data Center Switch"},
		"EC8A48": {"Arista Networks", "Data Center Switch"},
		"FC59C0": {"Arista Networks", "Data Center Switch"},
		"FCBD67": {"Arista Networks", "Data Center Switch"},
		"0001D7": {"F5 Networks", "ADC / Load Balancer Appliance"},
		"000A49": {"F5 Networks", "ADC / Load Balancer Appliance"},
		"0023E9": {"F5 Networks", "ADC / Load Balancer Appliance"},
		"0094A1": {"F5 Networks", "ADC / Load Balancer Appliance"},
		"14A9D0": {"F5 Networks", "ADC / Load Balancer Appliance"},
		"F41563": {"F5 Networks", "ADC / Load Balancer Appliance"},
		"F48771": {"Infoblox", "DDI / DNS-DHCP Appliance"},

		// ISP / Carrier / SD-WAN / Wireless (Ciena, Adtran, Calix, Cradlepoint, Peplink, Cambium, DrayTek, VeloCloud, Silver Peak)
		"00238A": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"0479FD": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"144E2A": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"1892A4": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"1C1161": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"208058": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"2C39C1": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"54C33E": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"5C07A4": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"7487BB": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"78D71A": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"848DCE": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"94434D": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"9C7A03": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"AC89D2": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"C4836F": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"C8CA79": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"D0196A": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"D439B8": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"D4B7D0": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"E09B27": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"E46D7F": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"ECB0E1": {"Ciena Corporation", "Carrier Optical / Ethernet Switch"},
		"00014F": {"Adtran Inc.", "Network / Access Router"},
		"001992": {"Adtran Inc.", "Network / Access Router"},
		"002445": {"Adtran Inc.", "Network / Access Router"},
		"00A0C8": {"Adtran Inc.", "Network / Access Router"},
		"205F3D": {"Adtran Inc.", "Network / Access Router"},
		"28D0CB": {"Adtran Inc.", "Network / Access Router"},
		"38F8F6": {"Adtran Inc.", "Network / Access Router"},
		"5422E0": {"Adtran Inc.", "Network / Access Router"},
		"AC139C": {"Adtran Inc.", "Network / Access Router"},
		"AC51EE": {"Adtran Inc.", "Network / Access Router"},
		"CC6618": {"Adtran Inc.", "Network / Access Router"},
		"00025D": {"Calix Inc.", "Broadband ONT / Access Router"},
		"000631": {"Calix Inc.", "Broadband ONT / Access Router"},
		"04BC9F": {"Calix Inc.", "Broadband ONT / Access Router"},
		"1074C5": {"Calix Inc.", "Broadband ONT / Access Router"},
		"142103": {"Calix Inc.", "Broadband ONT / Access Router"},
		"1C8B76": {"Calix Inc.", "Broadband ONT / Access Router"},
		"44657F": {"Calix Inc.", "Broadband ONT / Access Router"},
		"487746": {"Calix Inc.", "Broadband ONT / Access Router"},
		"4C4341": {"Calix Inc.", "Broadband ONT / Access Router"},
		"5CDB36": {"Calix Inc.", "Broadband ONT / Access Router"},
		"60DB98": {"Calix Inc.", "Broadband ONT / Access Router"},
		"84D343": {"Calix Inc.", "Broadband ONT / Access Router"},
		"B89470": {"Calix Inc.", "Broadband ONT / Access Router"},
		"CCBE59": {"Calix Inc.", "Broadband ONT / Access Router"},
		"D0768F": {"Calix Inc.", "Broadband ONT / Access Router"},
		"E46CD1": {"Calix Inc.", "Broadband ONT / Access Router"},
		"EC4F82": {"Calix Inc.", "Broadband ONT / Access Router"},
		"F885F9": {"Calix Inc.", "Broadband ONT / Access Router"},
		"003044": {"Cradlepoint", "Cellular WAN Router"},
		"00E01C": {"Cradlepoint", "Cellular WAN Router"},
		"00116E": {"Peplink / Pepwave", "Multi-WAN / SD-WAN Router"},
		"001ADD": {"Peplink / Pepwave", "Multi-WAN / SD-WAN Router"},
		"1056CA": {"Peplink / Pepwave", "Multi-WAN / SD-WAN Router"},
		"A8C0EA": {"Peplink / Pepwave", "Multi-WAN / SD-WAN Router"},
		"D413F8": {"Peplink / Pepwave", "Multi-WAN / SD-WAN Router"},
		"000456": {"Cambium Networks", "Fixed Wireless / AP Infrastructure"},
		"30CBC7": {"Cambium Networks", "Fixed Wireless / AP Infrastructure"},
		"58C17A": {"Cambium Networks", "Fixed Wireless / AP Infrastructure"},
		"906D62": {"Cambium Networks", "Fixed Wireless / AP Infrastructure"},
		"B4A25C": {"Cambium Networks", "Fixed Wireless / AP Infrastructure"},
		"BCA993": {"Cambium Networks", "Fixed Wireless / AP Infrastructure"},
		"BCE67C": {"Cambium Networks", "Fixed Wireless / AP Infrastructure"},
		"FC1165": {"Cambium Networks", "Fixed Wireless / AP Infrastructure"},
		"001DAA": {"DrayTek Corp.", "VPN / Broadband Router"},
		"00507F": {"DrayTek Corp.", "VPN / Broadband Router"},
		"1449BC": {"DrayTek Corp.", "VPN / Broadband Router"},
		"001BBC": {"Silver Peak (HPE Aruba)", "SD-WAN Edge Appliance"},
		"F08EDB": {"VMware VeloCloud", "SD-WAN Edge Appliance"},

		// Aruba / HPE / Ruckus / Netgear / TP-Link
		"000B86": {"Aruba Networks (HPE)", "Wireless / Network Infrastructure"},
		"24DE9A": {"Aruba Networks (HPE)", "Wireless / Network Infrastructure"},
		"9C1C12": {"Aruba Networks (HPE)", "Wireless / Network Infrastructure"},
		"001392": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"001D2E": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"001F41": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"00227F": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"002482": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"0025C4": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"24C9A1": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"2C5D93": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"50A733": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"589396": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"74911A": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"84183A": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"C08ADE": {"Ruckus Wireless", "Wireless / Network Infrastructure"},
		"00146C": {"Netgear", "Network Switch / Router"},
		"001F33": {"Netgear", "Network Switch / Router"},
		"20E52A": {"Netgear", "Network Switch / Router"},
		"A040A0": {"Netgear", "Network Switch / Router"},
		"14CC20": {"TP-Link", "Network / Wireless Device"},
		"50C7BF": {"TP-Link", "Network / Wireless Device"},
		"8416F9": {"TP-Link", "Network / Wireless Device"},
		"98DAC4": {"TP-Link", "Network / Wireless Device"},
		"B0BE76": {"TP-Link", "Network / Wireless Device"},

		// Raspberry Pi & Embedded SBC / IoT
		"B827EB": {"Raspberry Pi Foundation", "SBC / Embedded Linux Host"},
		"DCA632": {"Raspberry Pi Trading", "SBC / Embedded Linux Host"},
		"E45F01": {"Raspberry Pi Trading", "SBC / Embedded Linux Host"},
		"28CDC1": {"Raspberry Pi Trading", "SBC / Embedded Linux Host"},
		"D83ADD": {"Raspberry Pi Trading", "SBC / Embedded Linux Host"},
		"2CF05D": {"Espressif Inc.", "IoT Microcontroller (ESP32/ESP8266)"},
		"240AC4": {"Espressif Inc.", "IoT Microcontroller (ESP32/ESP8266)"},
		"30AEA4": {"Espressif Inc.", "IoT Microcontroller (ESP32/ESP8266)"},
		"84F3EB": {"Espressif Inc.", "IoT Microcontroller (ESP32/ESP8266)"},
		"A020A6": {"Espressif Inc.", "IoT Microcontroller (ESP32/ESP8266)"},
		"CC50E3": {"Espressif Inc.", "IoT Microcontroller (ESP32/ESP8266)"},

		// NAS & Storage (Synology / QNAP)
		"001132": {"Synology Inc.", "NAS / Storage Appliance"},
		"9009D0": {"Synology Inc.", "NAS / Storage Appliance"},
		"00089B": {"QNAP Systems", "NAS / Storage Appliance"},
		"245EBE": {"QNAP Systems", "NAS / Storage Appliance"},

		// PC, Workstation & Server Vendors (Dell, HP, Lenovo, Intel, Supermicro)
		"001422": {"Dell Inc.", "Workstation / Server"},
		"141877": {"Dell Inc.", "Workstation / Server"},
		"180373": {"Dell Inc.", "Workstation / Server"},
		"1866DA": {"Dell Inc.", "Workstation / Server"},
		"246E96": {"Dell Inc.", "Workstation / Server"},
		"3417EB": {"Dell Inc.", "Workstation / Server"},
		"4C7625": {"Dell Inc.", "Workstation / Server"},
		"549F35": {"Dell Inc.", "Workstation / Server"},
		"74867A": {"Dell Inc.", "Workstation / Server"},
		"847BEB": {"Dell Inc.", "Workstation / Server"},
		"989096": {"Dell Inc.", "Workstation / Server"},
		"B8CA3A": {"Dell Inc.", "Workstation / Server"},
		"D4BED9": {"Dell Inc.", "Workstation / Server"},
		"F8B156": {"Dell Inc.", "Workstation / Server"},
		"F8BC12": {"Dell Inc.", "Workstation / Server"},
		"001B21": {"Intel Corporate", "Workstation / Client"},
		"001E67": {"Intel Corporate", "Workstation / Client"},
		"3C970E": {"Intel Corporate", "Workstation / Client"},
		"6805CA": {"Intel Corporate", "Workstation / Client"},
		"8C8CAA": {"Intel Corporate", "Workstation / Client"},
		"A4BF01": {"Intel Corporate", "Workstation / Client"},
		"002590": {"Super Micro Computer", "Server / BMC Appliance"},
		"0CC47A": {"Super Micro Computer", "Server / BMC Appliance"},
		"3CECEF": {"Super Micro Computer", "Server / BMC Appliance"},
		"AC1F6B": {"Super Micro Computer", "Server / BMC Appliance"},

		// Apple
		"001CB3": {"Apple, Inc.", "Apple Workstation / Mobile"},
		"002500": {"Apple, Inc.", "Apple Workstation / Mobile"},
		"28CFE9": {"Apple, Inc.", "Apple Workstation / Mobile"},
		"3C0630": {"Apple, Inc.", "Apple Workstation / Mobile"},
		"406C8F": {"Apple, Inc.", "Apple Workstation / Mobile"},
		"600308": {"Apple, Inc.", "Apple Workstation / Mobile"},
		"7831C1": {"Apple, Inc.", "Apple Workstation / Mobile"},
		"A483E7": {"Apple, Inc.", "Apple Workstation / Mobile"},
		"BC52B7": {"Apple, Inc.", "Apple Workstation / Mobile"},
		"F01898": {"Apple, Inc.", "Apple Workstation / Mobile"},

		// VoIP Phones (Polycom, Yealink, Grandstream)
		"0004F2": {"Polycom", "VoIP Phone / Endpoint"},
		"64167F": {"Polycom", "VoIP Phone / Endpoint"},
		"001565": {"Yealink", "VoIP Phone / Endpoint"},
		"805EC0": {"Yealink", "VoIP Phone / Endpoint"},
		"000B82": {"Grandstream Networks", "VoIP Phone / Endpoint"},
		"C074AD": {"Grandstream Networks", "VoIP Phone / Endpoint"},

		// Printers (Brother, Canon, Epson, Zebra)
		"008077": {"Brother Industries", "Network Printer / MFP"},
		"30055C": {"Brother Industries", "Network Printer / MFP"},
		"001E8F": {"Canon Inc.", "Network Printer / MFP"},
		"0026AB": {"Seiko Epson", "Network Printer / MFP"},
		"00074D": {"Zebra Technologies", "Label / Thermal Printer"},

		// IP Cameras (Axis, Hikvision, Dahua)
		"00408C": {"Axis Communications", "IP Camera / Video Encoder"},
		"ACCC8E": {"Axis Communications", "IP Camera / Video Encoder"},
		"2857BE": {"Hikvision", "IP Camera / NVR"},
		"4419B6": {"Hikvision", "IP Camera / NVR"},
		"C056E3": {"Hikvision", "IP Camera / NVR"},
		"3CEF8C": {"Dahua Technology", "IP Camera / NVR"},
	}

	hexDigitCleaner    = regexp.MustCompile(`[^0-9A-Fa-f]`)
	titleTagRegex      = regexp.MustCompile(`(?is)<title[^>]*>\s*([^<\r\n]+?)\s*</title>`)
	serverHdrRegex     = regexp.MustCompile(`(?im)^Server:\s*([^\r\n]+)`)
	vendorSlugUnsafeRE = regexp.MustCompile(`[^a-zA-Z0-9\-]`)
	arpMacRegex        = regexp.MustCompile(`([0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2}`)
	arpIPRegex         = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// loadSystemOUIFiles loads any installed system IEEE OUI tables once into memory.
func loadSystemOUIFiles() {
	sysOUIMap = make(map[string]string, 36000)

	// Priority 1: compact prefix files (<HEX6> <Vendor>)
	compactPaths := []string{
		"/usr/share/nmap/nmap-mac-prefixes",
		"/usr/share/arp-scan/ieee-oui.txt",
	}
	for _, p := range compactPaths {
		if f, err := os.Open(p); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if len(line) < 7 || line[0] == '#' {
					continue
				}
				prefix := strings.ToUpper(line[:6])
				vendor := strings.TrimSpace(line[6:])
				if len(prefix) == 6 && vendor != "" {
					if _, exists := sysOUIMap[prefix]; !exists {
						sysOUIMap[prefix] = vendor
					}
				}
			}
			_ = f.Close()
			if len(sysOUIMap) > 1000 {
				return
			}
		}
	}

	// Priority 2: standard IEEE oui.txt files ("AABBCC     (base 16)\t\tVendor Name")
	ieeePaths := []string{
		"/usr/share/ieee-data/oui.txt",
		"/var/lib/ieee-data/oui.txt",
		"/usr/share/misc/oui.txt",
	}
	for _, p := range ieeePaths {
		if f, err := os.Open(p); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := sc.Text()
				if strings.Contains(line, "(base 16)") {
					parts := strings.SplitN(line, "(base 16)", 2)
					if len(parts) == 2 {
						prefix := strings.ToUpper(hexDigitCleaner.ReplaceAllString(parts[0], ""))
						vendor := strings.TrimSpace(parts[1])
						if len(prefix) == 6 && vendor != "" {
							sysOUIMap[prefix] = vendor
						}
					}
				}
			}
			_ = f.Close()
			if len(sysOUIMap) > 1000 {
				return
			}
		}
	}
}

// NormalizeMAC formats any MAC string into uppercase colon-separated XX:XX:XX:XX:XX:XX
// and returns the 6-hex-char OUI prefix and 6-hex-char NIC suffix.
// Also handles unpadded macOS/BSD arp MACs such as "a:1b:2:3c:4d:5".
func NormalizeMAC(mac string) (formattedMAC string, ouiHex string, nicHex string, valid bool) {
	trimmed := strings.TrimSpace(mac)
	var cleaned string
	if sep := ""; strings.Contains(trimmed, ":") {
		sep = ":"
		parts := strings.Split(trimmed, sep)
		if len(parts) == 6 {
			var b strings.Builder
			for _, p := range parts {
				p = hexDigitCleaner.ReplaceAllString(p, "")
				if len(p) == 1 {
					b.WriteByte('0')
				}
				b.WriteString(p)
			}
			cleaned = strings.ToUpper(b.String())
		}
	} else if strings.Contains(trimmed, "-") {
		parts := strings.Split(trimmed, "-")
		if len(parts) == 6 {
			var b strings.Builder
			for _, p := range parts {
				p = hexDigitCleaner.ReplaceAllString(p, "")
				if len(p) == 1 {
					b.WriteByte('0')
				}
				b.WriteString(p)
			}
			cleaned = strings.ToUpper(b.String())
		}
	}
	if cleaned == "" {
		cleaned = strings.ToUpper(hexDigitCleaner.ReplaceAllString(trimmed, ""))
	}
	if len(cleaned) != 12 || cleaned == "000000000000" || cleaned == "FFFFFFFFFFFF" {
		return mac, "", "", false
	}
	formattedMAC = fmt.Sprintf("%s:%s:%s:%s:%s:%s",
		cleaned[0:2], cleaned[2:4], cleaned[4:6],
		cleaned[6:8], cleaned[8:10], cleaned[10:12])
	return formattedMAC, cleaned[0:6], cleaned[6:12], true
}

// IsLocallyAdministeredMAC checks the IEEE 802 U/L bit (bit 1 of first octet).
// Randomized mobile/client privacy MACs and container virtual bridges set this bit.
func IsLocallyAdministeredMAC(ouiHex string) bool {
	if len(ouiHex) < 2 {
		return false
	}
	// Second hex character of first byte has bit 1 set if it is 2, 3, 6, 7, A, B, E, F
	// (Unicast LAA specifically is 2, 6, A, E)
	switch ouiHex[1] {
	case '2', '6', 'A', 'E':
		return true
	}
	return false
}

// NormalizeVendorName converts raw IEEE corporate registrations (such as "Routerboard.com")
// into recognizable enterprise vendor names (such as "MikroTik").
func NormalizeVendorName(vendor string) string {
	vLow := strings.ToLower(strings.TrimSpace(vendor))
	switch {
	case strings.Contains(vLow, "routerboard") || strings.Contains(vLow, "mikrotik"):
		return "MikroTik"
	case strings.Contains(vLow, "yealink"):
		return "Yealink"
	case strings.Contains(vLow, "ubiquiti"):
		return "Ubiquiti Inc."
	case strings.Contains(vLow, "fortinet"):
		return "Fortinet"
	case strings.Contains(vLow, "palo alto"):
		return "Palo Alto Networks"
	case strings.Contains(vLow, "meraki"):
		return "Cisco Meraki"
	case strings.Contains(vLow, "sonicwall"):
		return "SonicWall"
	case strings.Contains(vLow, "peplink") || strings.Contains(vLow, "pepwave"):
		return "Peplink / Pepwave"
	case strings.Contains(vLow, "cradlepoint"):
		return "Cradlepoint"
	}
	return vendor
}

// InferCategoryFromVendor maps a vendor name to a meaningful hardware/device role category.
func InferCategoryFromVendor(vendor string) string {
	v := strings.ToLower(vendor)
	switch {
	case strings.Contains(v, "vmware") && !strings.Contains(v, "velocloud"):
		return "Virtual Machine (VMware)"
	case strings.Contains(v, "hyper-v"):
		return "Virtual Machine (Hyper-V)"
	case strings.Contains(v, "virtualbox") || strings.Contains(v, "pcs systemtechnik"):
		return "Virtual Machine (VirtualBox)"
	case strings.Contains(v, "proxmox"):
		return "Virtual Machine (Proxmox)"
	case strings.Contains(v, "qemu") || strings.Contains(v, "kvm") || strings.Contains(v, "xen"):
		return "Virtual Machine"
	case strings.Contains(v, "fortinet") || strings.Contains(v, "palo alto") || strings.Contains(v, "sonicwall") || strings.Contains(v, "watchguard") || strings.Contains(v, "sophos") || strings.Contains(v, "check point") || strings.Contains(v, "barracuda"):
		return "Firewall / Security Appliance"
	case strings.Contains(v, "mikrotik") || strings.Contains(v, "routerboard"):
		return "Gateway / RouterOS Appliance"
	case strings.Contains(v, "ubiquiti"):
		return "Network / UniFi Infrastructure"
	case strings.Contains(v, "meraki"):
		return "Cloud-Managed Network Appliance"
	case strings.Contains(v, "arista"):
		return "Data Center Switch"
	case strings.Contains(v, "f5 networks") || strings.Contains(v, "citrix") || strings.Contains(v, "a10 networks"):
		return "ADC / Load Balancer Appliance"
	case strings.Contains(v, "infoblox") || strings.Contains(v, "bluecat"):
		return "DDI / DNS-DHCP Appliance"
	case strings.Contains(v, "ciena") || strings.Contains(v, "infinera") || strings.Contains(v, "nokia"):
		return "Carrier Optical / Ethernet Switch"
	case strings.Contains(v, "cradlepoint") || strings.Contains(v, "sierra wireless"):
		return "Cellular WAN Router"
	case strings.Contains(v, "peplink") || strings.Contains(v, "pepwave") || strings.Contains(v, "velocloud") || strings.Contains(v, "silver peak"):
		return "SD-WAN / Multi-WAN Router"
	case strings.Contains(v, "calix") || strings.Contains(v, "adtran") || strings.Contains(v, "zhone") || strings.Contains(v, "dasannetworks"):
		return "Broadband ONT / Access Router"
	case strings.Contains(v, "cisco") || strings.Contains(v, "juniper") || strings.Contains(v, "extreme networks") || strings.Contains(v, "brocade") || strings.Contains(v, "foundry") || strings.Contains(v, "allied telesis") || strings.Contains(v, "alcatel"):
		return "Network Switch / Router"
	case strings.Contains(v, "aruba") || strings.Contains(v, "ruckus") || strings.Contains(v, "cambium") || strings.Contains(v, "engenius") || strings.Contains(v, "aerohive"):
		return "Wireless / Network Infrastructure"
	case strings.Contains(v, "netgear") || strings.Contains(v, "tp-link") || strings.Contains(v, "d-link") || strings.Contains(v, "linksys") || strings.Contains(v, "zyxel") || strings.Contains(v, "draytek") || strings.Contains(v, "arris") || strings.Contains(v, "commscope"):
		return "Network / Broadband Device"
	case strings.Contains(v, "raspberry"):
		return "SBC / Embedded Linux Host"
	case strings.Contains(v, "espressif") || strings.Contains(v, "arduino") || strings.Contains(v, "tuya") || strings.Contains(v, "shelly") || strings.Contains(v, "sonoff") || strings.Contains(v, "particle"):
		return "IoT / Smart Device"
	case strings.Contains(v, "synology") || strings.Contains(v, "qnap") || strings.Contains(v, "netapp") || strings.Contains(v, "drobo") || strings.Contains(v, "buffalo"):
		return "NAS / Storage Appliance"
	case strings.Contains(v, "polycom") || strings.Contains(v, "yealink") || strings.Contains(v, "grandstream") || strings.Contains(v, "snom") || strings.Contains(v, "avaya") || strings.Contains(v, "mitel") || strings.Contains(v, "audiocodes"):
		return "VoIP Phone / Endpoint"
	case strings.Contains(v, "brother") || strings.Contains(v, "canon") || strings.Contains(v, "epson") || strings.Contains(v, "lexmark") || strings.Contains(v, "xerox") || strings.Contains(v, "ricoh") || strings.Contains(v, "kyocera") || strings.Contains(v, "konica") || strings.Contains(v, "zebra"):
		return "Network Printer / MFP"
	case strings.Contains(v, "hikvision") || strings.Contains(v, "dahua") || strings.Contains(v, "axis") || strings.Contains(v, "hanwha") || strings.Contains(v, "vivotek") || strings.Contains(v, "reolink") || strings.Contains(v, "amcrest"):
		return "IP Camera / NVR"
	case strings.Contains(v, "apple"):
		return "Apple Workstation / Mobile"
	case strings.Contains(v, "dell") || strings.Contains(v, "lenovo") || strings.Contains(v, "hewlett") || strings.Contains(v, "hp inc") || strings.Contains(v, "hpe") || strings.Contains(v, "super micro") || strings.Contains(v, "supermicro") || strings.Contains(v, "intel") || strings.Contains(v, "asustek") || strings.Contains(v, "gigabyte") || strings.Contains(v, "micro-star") || strings.Contains(v, "asrock"):
		return "Workstation / Server"
	case strings.Contains(v, "samsung") || strings.Contains(v, "google") || strings.Contains(v, "motorola") || strings.Contains(v, "xiaomi") || strings.Contains(v, "oneplus"):
		return "Mobile / Smart Device"
	case strings.Contains(v, "roku") || strings.Contains(v, "sonos") || strings.Contains(v, "nintendo") || strings.Contains(v, "sony") || strings.Contains(v, "amazon") || strings.Contains(v, "lg electronics") || strings.Contains(v, "vizio"):
		return "Media / Consumer Device"
	case strings.Contains(v, "american power") || strings.Contains(v, "schneider") || strings.Contains(v, "cyberpower") || strings.Contains(v, "eaton") || strings.Contains(v, "tripp lite"):
		return "UPS / Power Management"
	default:
		return ""
	}
}

// LookupOUI resolves the manufacturer name and hardware category from a MAC address.
func LookupOUI(mac string) (vendor string, category string) {
	_, ouiHex, _, valid := NormalizeMAC(mac)
	if !valid {
		return "Unknown", ""
	}

	// 1. Check built-in curated OUI map first
	if rec, ok := builtinOUIMap[ouiHex]; ok {
		return rec.Vendor, rec.Category
	}

	// 2. Check system IEEE OUI database if available on host OS
	sysOUIOnce.Do(loadSystemOUIFiles)
	if sysVendor, ok := sysOUIMap[ouiHex]; ok && sysVendor != "" {
		normVendor := NormalizeVendorName(sysVendor)
		return normVendor, InferCategoryFromVendor(sysVendor)
	}

	// 3. Check if MAC has the IEEE Locally Administered (LAA) bit set (e.g. iOS/Android/Windows randomized MAC)
	if IsLocallyAdministeredMAC(ouiHex) {
		return "Randomized / Private MAC", "Client (Privacy MAC)"
	}

	return fmt.Sprintf("Unlisted OUI (%s:%s:%s)", ouiHex[0:2], ouiHex[2:4], ouiHex[4:6]), ""
}

// FormatOUIFallbackHostname constructs a descriptive identifier from the OUI vendor and MAC
// when DNS / NetBIOS / mDNS hostname resolution fails.
func FormatOUIFallbackHostname(mac string, vendor string) string {
	_, ouiHex, nicHex, valid := NormalizeMAC(mac)
	if !valid {
		return "Unknown"
	}

	shortNIC := strings.ToLower(nicHex)
	if len(shortNIC) > 6 {
		shortNIC = shortNIC[len(shortNIC)-6:]
	}

	if vendor == "" || vendor == "Unknown" || vendor == "Generic" || strings.HasPrefix(vendor, "Unlisted OUI") {
		return fmt.Sprintf("oui-%s-%s", strings.ToLower(ouiHex), shortNIC)
	}

	if strings.Contains(vendor, "Randomized") || strings.Contains(vendor, "Private MAC") {
		return fmt.Sprintf("private-mac-%s", shortNIC)
	}

	// Create a clean, readable slug from the manufacturer name (e.g. "Ubiquiti-3a4b5c [OUI]")
	slug := cleanVendorSlug(vendor)
	return fmt.Sprintf("%s-%s [OUI]", slug, shortNIC)
}

func cleanVendorSlug(vendor string) string {
	v := vendor
	// Strip corporate suffixes for concise hostname display
	suffixes := []string{
		", Inc.", " Inc.", " Inc", " Corporate", " Corporation", " Corp.", " Corp",
		" Co., Ltd.", " Co.,Ltd.", " Co., Ltd", " Co.", " Ltd.", " Ltd",
		" Foundation", " Trading", " Technologies", " Technology", " Systems",
		" Networks", " Solutions", " International", " Electronics", " Computer",
	}
	for _, suf := range suffixes {
		if strings.HasSuffix(strings.ToLower(v), strings.ToLower(suf)) {
			v = strings.TrimSpace(v[:len(v)-len(suf)])
		}
	}
	fields := strings.Fields(v)
	if len(fields) > 2 {
		v = strings.Join(fields[:2], "-")
	} else {
		v = strings.Join(fields, "-")
	}
	v = vendorSlugUnsafeRE.ReplaceAllString(v, "")
	if v == "" {
		return "Device"
	}
	return v
}

// ParseNetBIOSResponse parses a raw UDP 137 NBSTAT response packet and extracts
// the unique NetBIOS computer name, workgroup/domain name, and 6-byte Unit ID MAC address.
func ParseNetBIOSResponse(buf []byte) (computerName string, workgroup string, macAddr string) {
	if len(buf) < 57 {
		return "", "", ""
	}
	numNames := int(buf[56])
	if numNames <= 0 || 57+(numNames*18) > len(buf) {
		return "", "", ""
	}

	offset := 57
	for i := 0; i < numNames; i++ {
		entry := buf[offset : offset+18]
		offset += 18

		rawName := strings.TrimSpace(string(entry[0:15]))
		// Strip non-printable characters
		cleanChars := make([]rune, 0, len(rawName))
		for _, r := range rawName {
			if r >= 32 && r <= 126 {
				cleanChars = append(cleanChars, r)
			}
		}
		name := strings.TrimSpace(string(cleanChars))
		if name == "" {
			continue
		}

		suffix := entry[15]
		isGroup := (entry[16] & 0x80) != 0

		if !isGroup && (suffix == 0x00 || suffix == 0x20) {
			if computerName == "" || suffix == 0x00 {
				computerName = name
			}
		} else if isGroup && suffix == 0x00 && workgroup == "" {
			workgroup = name
		}
	}

	// Immediately following the name table is the 6-byte Unit ID (MAC address)
	if offset+6 <= len(buf) {
		m := buf[offset : offset+6]
		if !(m[0] == 0 && m[1] == 0 && m[2] == 0 && m[3] == 0 && m[4] == 0 && m[5] == 0) {
			macAddr = fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5])
		}
	}

	return computerName, workgroup, macAddr
}

// QueryNetBIOS sends a UDP 137 NBSTAT query to the target IP and parses its response.
func QueryNetBIOS(ipStr string, timeout time.Duration) (computerName string, workgroup string, macAddr string) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(ipStr, "137"), timeout)
	if err != nil {
		return "", "", ""
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	pkt := append(
		[]byte{0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		[]byte("\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01")...,
	)
	if _, err := conn.Write(pkt); err != nil {
		return "", "", ""
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 57 {
		return "", "", ""
	}
	return ParseNetBIOSResponse(buf[:n])
}

// QueryMDNSReversePTR sends a unicast DNS PTR query directly to port 5353 on the target IP
// to discover Bonjour / Avahi `.local` hostnames without relying on multicast or central DNS.
func QueryMDNSReversePTR(ipStr string, timeout time.Duration) string {
	parsedIP := net.ParseIP(ipStr).To4()
	if parsedIP == nil {
		return ""
	}

	ptrLabels := []string{
		fmt.Sprintf("%d", parsedIP[3]),
		fmt.Sprintf("%d", parsedIP[2]),
		fmt.Sprintf("%d", parsedIP[1]),
		fmt.Sprintf("%d", parsedIP[0]),
		"in-addr",
		"arpa",
	}

	// Build DNS header (ID 0x4d44, standard query)
	pkt := []byte{0x4d, 0x44, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, l := range ptrLabels {
		pkt = append(pkt, byte(len(l)))
		pkt = append(pkt, []byte(l)...)
	}
	// Null root label + QTYPE PTR (0x000c) + QCLASS IN with unicast-response bit (0x8001)
	pkt = append(pkt, 0x00, 0x00, 0x0c, 0x80, 0x01)

	conn, err := net.DialTimeout("udp", net.JoinHostPort(ipStr, "5353"), timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return ""
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return ""
	}

	return parseDNSPTRName(buf[:n])
}

// parseDNSPTRName extracts the first PTR domain target from a raw DNS response packet.
func parseDNSPTRName(msg []byte) string {
	if len(msg) < 12 {
		return ""
	}
	qdCount := int(msg[4])<<8 | int(msg[5])
	anCount := int(msg[6])<<8 | int(msg[7])
	if anCount == 0 {
		return ""
	}

	offset := 12
	// Skip Question Section
	for i := 0; i < qdCount; i++ {
		_, nextOff := decodeDNSName(msg, offset, 0)
		if nextOff < 0 || nextOff+4 > len(msg) {
			return ""
		}
		offset = nextOff + 4
	}

	// Read Answer Section
	for i := 0; i < anCount; i++ {
		_, nextOff := decodeDNSName(msg, offset, 0)
		if nextOff < 0 || nextOff+10 > len(msg) {
			return ""
		}
		rType := int(msg[nextOff])<<8 | int(msg[nextOff+1])
		rdLen := int(msg[nextOff+8])<<8 | int(msg[nextOff+9])
		rdataOffset := nextOff + 10
		if rdataOffset+rdLen > len(msg) {
			return ""
		}
		if rType == 12 { // PTR record
			target, _ := decodeDNSName(msg, rdataOffset, 0)
			if target != "" {
				return strings.TrimSuffix(target, ".")
			}
		}
		offset = rdataOffset + rdLen
	}
	return ""
}

func decodeDNSName(msg []byte, offset int, depth int) (string, int) {
	if depth > 10 || offset < 0 || offset >= len(msg) {
		return "", -1
	}
	var labels []string
	curr := offset
	jumped := false
	nextOffset := -1

	for curr < len(msg) {
		length := int(msg[curr])
		if length == 0 {
			if !jumped {
				nextOffset = curr + 1
			}
			break
		}
		// DNS compression pointer (top 2 bits 11)
		if (length & 0xC0) == 0xC0 {
			if curr+1 >= len(msg) {
				return "", -1
			}
			ptr := ((length & 0x3F) << 8) | int(msg[curr+1])
			if !jumped {
				nextOffset = curr + 2
				jumped = true
			}
			sub, _ := decodeDNSName(msg, ptr, depth+1)
			if sub != "" {
				labels = append(labels, sub)
			}
			break
		}
		curr++
		if curr+length > len(msg) {
			return "", -1
		}
		labels = append(labels, string(msg[curr:curr+length]))
		curr += length
	}

	return strings.Join(labels, "."), nextOffset
}

// ProbeServiceIdentity grabs lightweight banners from open SSH, HTTP, or TLS ports
// to extract certificate common names, page titles, or OS/router server signatures.
func ProbeServiceIdentity(ipStr string, openServices []Service, timeout time.Duration) (certOrTitleHost string, serverHint string) {
	for _, srv := range openServices {
		switch srv.Port {
		case 22:
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(ipStr, "22"), timeout)
			if err == nil {
				_ = conn.SetReadDeadline(time.Now().Add(timeout))
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				_ = conn.Close()
				if n > 0 {
					banner := strings.TrimSpace(string(buf[:n]))
					if lines := strings.SplitN(banner, "\n", 2); len(lines) > 0 {
						serverHint = strings.TrimSpace(lines[0])
					}
				}
			}
		case 443, 8443:
			dialer := &net.Dialer{Timeout: timeout}
			conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(ipStr, fmt.Sprintf("%d", srv.Port)), &tls.Config{
				InsecureSkipVerify: true, //nolint:gosec // Diagnostic scanner inspecting device cert CN/SAN
			})
			if err == nil {
				certs := conn.ConnectionState().PeerCertificates
				_ = conn.Close()
				if len(certs) > 0 {
					c := certs[0]
					for _, dnsName := range c.DNSNames {
						if isValidDiscoveredHostname(dnsName, ipStr) {
							certOrTitleHost = dnsName
							break
						}
					}
					if certOrTitleHost == "" && isValidDiscoveredHostname(c.Subject.CommonName, ipStr) {
						certOrTitleHost = c.Subject.CommonName
					}
				}
			}
		case 80, 8080:
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(ipStr, fmt.Sprintf("%d", srv.Port)), timeout)
			if err == nil {
				_ = conn.SetDeadline(time.Now().Add(timeout))
				req := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: NetPulse/1.0\r\nConnection: close\r\n\r\n", ipStr)
				_, _ = conn.Write([]byte(req))
				buf := make([]byte, 2048)
				n, _ := conn.Read(buf)
				_ = conn.Close()
				if n > 0 {
					resp := string(buf[:n])
					if serverHint == "" {
						if m := serverHdrRegex.FindStringSubmatch(resp); len(m) > 1 {
							serverHint = strings.TrimSpace(m[1])
						}
					}
					if certOrTitleHost == "" {
						if m := titleTagRegex.FindStringSubmatch(resp); len(m) > 1 {
							title := strings.TrimSpace(m[1])
							if isInformativeWebTitle(title) {
								if serverHint == "" {
									serverHint = title
								}
							}
						}
					}
				}
			}
		}
	}
	return certOrTitleHost, serverHint
}

func isValidDiscoveredHostname(name string, ipStr string) bool {
	n := strings.TrimSpace(name)
	if n == "" || n == ipStr || strings.Contains(n, "*") || strings.Contains(n, " ") || len(n) > 64 {
		return false
	}
	low := strings.ToLower(n)
	genericCertNames := []string{"localhost", "invalid", "example.com", "default", "self-signed", "test"}
	for _, g := range genericCertNames {
		if low == g {
			return false
		}
	}
	return true
}

func isInformativeWebTitle(title string) bool {
	if len(title) < 3 || len(title) > 48 {
		return false
	}
	low := strings.ToLower(title)
	boring := []string{"index of", "404", "403", "401", "error", "redirect", "untitled", "welcome to nginx", "apache2", "iis"}
	for _, b := range boring {
		if strings.Contains(low, b) {
			return false
		}
	}
	return true
}

// GetLocalInterfaceMap returns a map of local IPv4 address -> local MAC address for this host.
func GetLocalInterfaceMap() map[string]string {
	localMap := make(map[string]string)
	ifaces, err := net.Interfaces()
	if err != nil {
		return localMap
	}
	for _, iface := range ifaces {
		if len(iface.HardwareAddr) < 6 {
			continue
		}
		mac := strings.ToUpper(iface.HardwareAddr.String())
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				localMap[ipnet.IP.To4().String()] = mac
			}
		}
	}
	return localMap
}

// ReadSystemARPTable collects IP -> MAC mappings from /proc/net/arp and OS neighbor tables (`ip neigh` / `arp -a`).
func ReadSystemARPTable() map[string]string {
	arpMap := make(map[string]string)

	// 1. Include the local machine's own interfaces so self-scans have accurate MAC + OUI
	for ip, mac := range GetLocalInterfaceMap() {
		if norm, _, _, ok := NormalizeMAC(mac); ok {
			arpMap[ip] = norm
		}
	}

	// 2. Parse /proc/net/arp on Linux
	if f, err := os.Open("/proc/net/arp"); err == nil {
		sc := bufio.NewScanner(f)
		if sc.Scan() { // skip header
			for sc.Scan() {
				fields := strings.Fields(sc.Text())
				if len(fields) >= 4 {
					ip := fields[0]
					mac := fields[3]
					if norm, _, _, ok := NormalizeMAC(mac); ok {
						arpMap[ip] = norm
					}
				}
			}
		}
		_ = f.Close()
	}

	// 3. Supplement with `ip neigh` on Linux, `arp -a` on Windows, or `arp -an` on macOS/BSD (avoids rDNS stalls)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if runtime.GOOS == "linux" {
		if out, err := exec.CommandContext(ctx, "ip", "-4", "neigh", "show").Output(); err == nil {
			sc := bufio.NewScanner(strings.NewReader(string(out)))
			for sc.Scan() {
				fields := strings.Fields(sc.Text())
				// e.g. "192.168.80.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE"
				for i := 0; i < len(fields)-1; i++ {
					if fields[i] == "lladdr" {
						if norm, _, _, ok := NormalizeMAC(fields[i+1]); ok {
							arpMap[fields[0]] = norm
						}
					}
				}
			}
		}
	} else {
		arpArgs := []string{"-an"}
		if runtime.GOOS == "windows" {
			arpArgs = []string{"-a"}
		}
		if out, err := exec.CommandContext(ctx, "arp", arpArgs...).Output(); err == nil {
			sc := bufio.NewScanner(strings.NewReader(string(out)))
			for sc.Scan() {
				line := sc.Text()
				ipMatch := arpIPRegex.FindString(line)
				macMatch := arpMacRegex.FindString(line)
				if ipMatch != "" && macMatch != "" {
					if norm, _, _, ok := NormalizeMAC(macMatch); ok {
						arpMap[ipMatch] = norm
					}
				}
			}
		}
	}

	return arpMap
}

// ResolveHostIdentity performs multi-protocol hostname discovery (Local Interface, Reverse DNS,
// NetBIOS NBSTAT, mDNS Unicast PTR, TLS/HTTP/SSH Service Inspection) and falls back to IEEE OUI
// hardware identification when a hostname cannot be resolved.
func ResolveHostIdentity(ipStr string, mac string, openServices []Service) (hostname string, resolvedMAC string, vendor string, inferredRole string) {
	return ResolveHostIdentityWithLocalIfaces(ipStr, mac, openServices, GetLocalInterfaceMap())
}

// ResolveHostIdentityWithLocalIfaces performs host identity resolution using a pre-fetched local interface map
// to avoid repeated net.Interfaces() syscalls during high-concurrency subnet scans.
func ResolveHostIdentityWithLocalIfaces(ipStr string, mac string, openServices []Service, localIfaces map[string]string) (hostname string, resolvedMAC string, vendor string, inferredRole string) {
	resolvedMAC = mac
	if norm, _, _, ok := NormalizeMAC(resolvedMAC); ok {
		resolvedMAC = norm
	}

	// 1. Check if IP belongs to this local host
	if localIfaces == nil {
		localIfaces = GetLocalInterfaceMap()
	}
	if localMAC, isLocal := localIfaces[ipStr]; isLocal {
		if resolvedMAC == "" || resolvedMAC == "Local/Direct" {
			resolvedMAC = localMAC
		}
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			hostname = strings.TrimSpace(h)
		}
	}

	// 2. Bounded Reverse DNS (PTR) lookup
	if hostname == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 450*time.Millisecond)
		names, err := net.DefaultResolver.LookupAddr(ctx, ipStr)
		cancel()
		if err == nil && len(names) > 0 {
			candidate := strings.TrimSuffix(strings.TrimSpace(names[0]), ".")
			if candidate != "" && candidate != ipStr {
				hostname = candidate
			}
		}
	}

	// 3. NetBIOS Node Status (UDP 137) - also extracts hardware MAC if missing!
	if hostname == "" || resolvedMAC == "" || resolvedMAC == "Local/Direct" {
		nbName, _, nbMAC := QueryNetBIOS(ipStr, 250*time.Millisecond)
		if hostname == "" && nbName != "" {
			hostname = nbName
		}
		if (resolvedMAC == "" || resolvedMAC == "Local/Direct") && nbMAC != "" {
			if norm, _, _, ok := NormalizeMAC(nbMAC); ok {
				resolvedMAC = norm
			}
		}
	}

	// 4. mDNS Unicast Reverse PTR (UDP 5353) for Apple / Linux Avahi / Printers / IoT
	if hostname == "" {
		if mdnsName := QueryMDNSReversePTR(ipStr, 250*time.Millisecond); mdnsName != "" {
			hostname = mdnsName
		}
	}

	// 5. Service Banner / TLS Certificate CN / HTTP Title inspection
	var serverHint string
	if len(openServices) > 0 {
		certHost, hint := ProbeServiceIdentity(ipStr, openServices, 300*time.Millisecond)
		if hostname == "" && certHost != "" {
			hostname = certHost
		}
		serverHint = hint
	}

	// 6. Perform IEEE OUI Lookup on the MAC address
	var ouiCategory string
	if resolvedMAC != "" && resolvedMAC != "Local/Direct" {
		vendor, ouiCategory = LookupOUI(resolvedMAC)
	} else {
		vendor = "Generic"
	}

	// 7. OUI Fallback when hostname fails to be detected
	if hostname == "" || hostname == "Unknown" {
		if resolvedMAC != "" && resolvedMAC != "Local/Direct" {
			hostname = FormatOUIFallbackHostname(resolvedMAC, vendor)
		} else if serverHint != "" {
			hostname = fmt.Sprintf("[%s]", truncateStr(serverHint, 20))
		} else {
			hostname = "Unknown"
		}
	}

	// 8. Determine Device Role combining Open Ports, Banners, and OUI Hardware Category
	inferredRole = determineDeviceRole(ipStr, openServices, ouiCategory, vendor, serverHint)

	return hostname, resolvedMAC, vendor, inferredRole
}

func determineDeviceRole(ipStr string, openServices []Service, ouiCategory string, vendor string, serverHint string) string {
	hasSMB := false
	hasSSH := false
	hasHTTP := false
	hasRDP := false
	hasDNS := false

	for _, s := range openServices {
		switch s.Port {
		case 445, 139:
			hasSMB = true
		case 22:
			hasSSH = true
		case 80, 443, 8080, 8443:
			hasHTTP = true
		case 3389:
			hasRDP = true
		case 53:
			hasDNS = true
		}
	}

	hintLower := strings.ToLower(serverHint)

	// 1. Gateway IP suffix convention (.1 or .254)
	if strings.HasSuffix(ipStr, ".1") || strings.HasSuffix(ipStr, ".254") {
		if ouiCategory != "" && (strings.Contains(ouiCategory, "Firewall") || strings.Contains(ouiCategory, "Router") || strings.Contains(ouiCategory, "UniFi") || strings.Contains(ouiCategory, "Network")) {
			return fmt.Sprintf("Gateway (%s)", vendor)
		}
		return "Gateway / Router"
	}

	// 2. Specific OUI Hardware Appliance categories (Printers, VoIP, Cameras, NAS, Firewalls, Virtual Machines, IoT)
	if ouiCategory != "" {
		switch {
		case strings.Contains(ouiCategory, "Firewall") ||
			strings.Contains(ouiCategory, "Printer") ||
			strings.Contains(ouiCategory, "VoIP") ||
			strings.Contains(ouiCategory, "Camera") ||
			strings.Contains(ouiCategory, "NAS") ||
			strings.Contains(ouiCategory, "UPS") ||
			strings.Contains(ouiCategory, "UniFi") ||
			strings.Contains(ouiCategory, "RouterOS") ||
			strings.Contains(ouiCategory, "Cloud-Managed") ||
			strings.Contains(ouiCategory, "Data Center Switch"):
			return ouiCategory
		}
	}

	// 3. Banner hints (e.g. RouterOS, Ubuntu, Debian, Dropbear, Cisco)
	switch {
	case strings.Contains(hintLower, "rosssh") || strings.Contains(hintLower, "routeros") || strings.Contains(hintLower, "mikrotik"):
		return "Gateway / RouterOS Appliance"
	case strings.Contains(hintLower, "ubuntu") || strings.Contains(hintLower, "debian") || strings.Contains(hintLower, "raspbian"):
		if strings.Contains(ouiCategory, "Virtual Machine") {
			return fmt.Sprintf("Linux VM (%s)", vendor)
		}
		return "Linux Server / Host"
	case strings.Contains(hintLower, "dropbear") || strings.Contains(hintLower, "openwrt"):
		return "Embedded Linux / Network Appliance"
	}

	// 4. Service port combinations + OUI enrichment
	if hasDNS {
		if ouiCategory != "" && strings.Contains(ouiCategory, "SBC") {
			return "DNS Server (Raspberry Pi)"
		}
		return "DNS Server"
	}
	if hasRDP || (hasSMB && !hasSSH) {
		if strings.Contains(ouiCategory, "Virtual Machine") {
			return fmt.Sprintf("Windows VM (%s)", vendor)
		}
		return "Windows Host"
	}
	if hasSSH && (hasHTTP || !hasSMB) {
		if strings.Contains(ouiCategory, "Virtual Machine") {
			return fmt.Sprintf("Linux VM (%s)", vendor)
		}
		if ouiCategory != "" && strings.Contains(ouiCategory, "SBC") {
			return ouiCategory
		}
		return "Linux / Network Appliance"
	}
	if hasHTTP {
		if ouiCategory != "" {
			return ouiCategory
		}
		return "Embedded Web Device"
	}

	// 5. Pure OUI fallback when no discerning TCP/UDP ports are open (e.g. ARP-only discovery)
	if ouiCategory != "" {
		return ouiCategory
	}

	return "Workstation / Client"
}
