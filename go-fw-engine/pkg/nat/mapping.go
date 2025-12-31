package nat

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// MappingType represents the type of NAT mapping
type MappingType string

const (
	SNAT         MappingType = "snat"
	DNAT         MappingType = "dnat"
	PortForward  MappingType = "port_forward"
	Masquerade   MappingType = "masquerade"
)

// Protocol represents network protocols
type Protocol string

const (
	ProtoTCP Protocol = "tcp"
	ProtoUDP Protocol = "udp"
	ProtoAny Protocol = "any"
)

// Mapping represents a NAT mapping
type Mapping struct {
	ID          string      `json:"id" yaml:"id"`
	Type        MappingType `json:"type" yaml:"type"`
	Description string      `json:"description,omitempty" yaml:"description,omitempty"`
	Source      Network     `json:"source" yaml:"source"`
	Destination Network     `json:"destination" yaml:"destination"`
	Protocol    Protocol    `json:"protocol" yaml:"protocol"`
	OrigPort    PortRange   `json:"orig_port" yaml:"orig_port"`
	NewPort     PortRange   `json:"new_port" yaml:"new_port"`
	OrigIP      net.IP      `json:"orig_ip" yaml:"orig_ip"`
	NewIP       net.IP      `json:"new_ip" yaml:"new_ip"`
	Enabled     bool        `json:"enabled" yaml:"enabled"`
}

// Network represents a network specification (IP/CIDR)
type Network struct {
	IP    net.IP
	Net   *net.IPNet
	Value string // Original value for serialization
}

// PortRange represents a port range
type PortRange struct {
	Start uint16
	End   uint16
	Value string // Original value for serialization
}

// NATMapping holds the actual translation mapping
type NATMapping struct {
	OriginalSrcIP   net.IP
	OriginalSrcPort uint16
	OriginalDstIP   net.IP
	OriginalDstPort uint16
	NewSrcIP        net.IP
	NewSrcPort      uint16
	NewDstIP        net.IP
	NewDstPort      uint16
	Protocol        Protocol
	Created         time.Time
	LastSeen        time.Time
	Timeout         time.Duration
	Lock            sync.RWMutex
}

// Key returns a string key for the original tuple
func (n *NATMapping) OriginalKey() string {
	return fmt.Sprintf("%s:%d->%s:%d:%s", 
		n.OriginalSrcIP.String(), n.OriginalSrcPort,
		n.OriginalDstIP.String(), n.OriginalDstPort,
		n.Protocol)
}

// ReverseKey returns a string key for the reverse tuple
func (n *NATMapping) ReverseKey() string {
	return fmt.Sprintf("%s:%d->%s:%d:%s", 
		n.NewDstIP.String(), n.NewDstPort,
		n.NewSrcIP.String(), n.NewSrcPort,
		n.Protocol)
}

// IsExpired checks if the mapping has expired
func (n *NATMapping) IsExpired() bool {
	n.Lock.RLock()
	defer n.Lock.RUnlock()
	return time.Since(n.LastSeen) > n.Timeout
}

// UpdateLastSeen updates the last seen time
func (n *NATMapping) UpdateLastSeen() {
	n.Lock.Lock()
	defer n.Lock.Unlock()
	n.LastSeen = time.Now()
}