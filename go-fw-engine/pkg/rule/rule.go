package rule

import (
	"fmt"
	"net"
	"strings"
)

// Action represents the action to take when a rule matches
type Action string

const (
	Allow Action = "allow"
	Deny  Action = "deny"
)

// Protocol represents network protocols
type Protocol string

const (
	ProtoTCP   Protocol = "tcp"
	ProtoUDP   Protocol = "udp"
	ProtoICMP  Protocol = "icmp"
	ProtoAny   Protocol = "any"
)

// Rule represents a firewall rule
type Rule struct {
	ID          string     `json:"id" yaml:"id"`
	Description string     `json:"description,omitempty" yaml:"description,omitempty"`
	Action      Action     `json:"action" yaml:"action"`
	Source      Network    `json:"source" yaml:"source"`
	Destination Network    `json:"destination" yaml:"destination"`
	Protocol    Protocol   `json:"protocol" yaml:"protocol"`
	SourcePort  PortRange  `json:"source_port,omitempty" yaml:"source_port,omitempty"`
	DestPort    PortRange  `json:"dest_port,omitempty" yaml:"dest_port,omitempty"`
	Application string     `json:"application,omitempty" yaml:"application,omitempty"` // For DPI
	Enabled     bool       `json:"enabled" yaml:"enabled"`
}

// Network represents a network specification (IP/CIDR)
type Network struct {
	IP    net.IP
	Net   *net.IPNet
	Value string // Original value for serialization
}

// ParseNetwork parses a network specification (IP or CIDR)
func ParseNetwork(networkStr string) (Network, error) {
	var result Network
	
	// Check if it's a CIDR
	if strings.Contains(networkStr, "/") {
		_, ipNet, err := net.ParseCIDR(networkStr)
		if err != nil {
			return result, fmt.Errorf("invalid CIDR: %s", networkStr)
		}
		result.Net = ipNet
		result.Value = networkStr
	} else {
		// It's a single IP
		ip := net.ParseIP(networkStr)
		if ip == nil {
			return result, fmt.Errorf("invalid IP: %s", networkStr)
		}
		result.IP = ip
		result.Value = networkStr
	}
	
	return result, nil
}

// Contains checks if an IP is contained in the network
func (n *Network) Contains(ip net.IP) bool {
	if n.IP != nil {
		return n.IP.Equal(ip)
	}
	if n.Net != nil {
		return n.Net.Contains(ip)
	}
	// If both are nil, it matches any
	return true
}

// PortRange represents a port range
type PortRange struct {
	Start uint16
	End   uint16
	Value string // Original value for serialization
}

// ParsePortRange parses a port range (e.g., "80", "80-90", "any")
func ParsePortRange(portStr string) (PortRange, error) {
	var result PortRange
	
	if portStr == "any" || portStr == "" {
		result.Start = 0
		result.End = 65535
		result.Value = "any"
		return result, nil
	}
	
	if strings.Contains(portStr, "-") {
		parts := strings.Split(portStr, "-")
		if len(parts) != 2 {
			return result, fmt.Errorf("invalid port range format: %s", portStr)
		}
		
		var start, end uint16
		fmt.Sscanf(parts[0], "%d", &start)
		fmt.Sscanf(parts[1], "%d", &end)
		
		if start > end {
			return result, fmt.Errorf("invalid port range: start > end")
		}
		
		result.Start = start
		result.End = end
		result.Value = portStr
	} else {
		var port uint16
		fmt.Sscanf(portStr, "%d", &port)
		result.Start = port
		result.End = port
		result.Value = portStr
	}
	
	return result, nil
}

// Contains checks if a port is in the range
func (p *PortRange) Contains(port uint16) bool {
	return port >= p.Start && port <= p.End
}

// PacketMatch represents a packet to match against rules
type PacketMatch struct {
	SourceIP   net.IP
	DestIP     net.IP
	SourcePort uint16
	DestPort   uint16
	Protocol   Protocol
}