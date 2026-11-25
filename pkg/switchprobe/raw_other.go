//go:build !linux && !windows && !darwin

package switchprobe

import (
	"fmt"
	"time"
)

// DiscoverNeighbors sniffs live LLDP/CDP frames from physical Ethernet interfaces.
// Unsupported platforms can still ingest offline captures via --pcap.
func DiscoverNeighbors(timeout time.Duration) ([]*SwitchNeighbor, error) {
	return nil, fmt.Errorf("live switch beacon capture is supported on Linux, macOS, and Windows (use '--pcap <file>' for offline PCAP analysis)")
}
