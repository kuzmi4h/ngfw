package nat

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// Config represents NAT configuration
type Config struct {
	Mappings []Mapping `json:"mappings" yaml:"mappings"`
}

// Engine manages NAT mappings
type Engine struct {
	mappings      map[string]Mapping
	activeNAT     map[string]*NATMapping
	mutex         sync.RWMutex
	cleanupTicker *time.Ticker
	done          chan struct{}
	portAllocator *PortAllocator
}

// NewEngine creates a new NAT engine
func NewEngine(config Config) *Engine {
	engine := &Engine{
		mappings:      make(map[string]Mapping),
		activeNAT:     make(map[string]*NATMapping),
		cleanupTicker: time.NewTicker(30 * time.Second),
		done:          make(chan struct{}),
		portAllocator: NewPortAllocator(1024, 65535),
	}

	// Load initial mappings
	for _, mapping := range config.Mappings {
		engine.mappings[mapping.ID] = mapping
	}

	// Start cleanup goroutine
	go engine.cleanupLoop()

	return engine
}

// AddMapping adds a NAT mapping
func (e *Engine) AddMapping(mapping Mapping) error {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	if _, exists := e.mappings[mapping.ID]; exists {
		return fmt.Errorf("mapping with ID %s already exists", mapping.ID)
	}

	e.mappings[mapping.ID] = mapping
	return nil
}

// RemoveMapping removes a NAT mapping
func (e *Engine) RemoveMapping(id string) error {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	if _, exists := e.mappings[id]; !exists {
		return fmt.Errorf("mapping with ID %s not found", id)
	}

	delete(e.mappings, id)
	return nil
}

// GetMapping returns a NAT mapping by ID
func (e *Engine) GetMapping(id string) (*Mapping, error) {
	e.mutex.RLock()
	defer e.mutex.RUnlock()

	if mapping, exists := e.mappings[id]; exists {
		return &mapping, nil
	}

	return nil, fmt.Errorf("mapping with ID %s not found", id)
}

// GetMappings returns all NAT mappings
func (e *Engine) GetMappings() []Mapping {
	e.mutex.RLock()
	defer e.mutex.RUnlock()

	result := make([]Mapping, 0, len(e.mappings))
	for _, mapping := range e.mappings {
		result = append(result, mapping)
	}
	return result
}

// Process processes a packet for NAT translation
func (e *Engine) Process(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16, protocol Protocol) (net.IP, uint16, net.IP, uint16, bool) {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	// Check for existing active NAT mapping first
	key := fmt.Sprintf("%s:%d->%s:%d:%s", srcIP.String(), srcPort, dstIP.String(), dstPort, protocol)
	if natMapping, exists := e.activeNAT[key]; exists && !natMapping.IsExpired() {
		natMapping.UpdateLastSeen()
		return natMapping.NewSrcIP, natMapping.NewSrcPort, natMapping.NewDstIP, natMapping.NewDstPort, true
	}

	// Look for a configured mapping that matches
	packetMatch := PacketMatch{
		SourceIP:   srcIP,
		SourcePort: srcPort,
		DestIP:     dstIP,
		DestPort:   dstPort,
		Protocol:   protocol,
	}

	for _, mapping := range e.mappings {
		if !mapping.Enabled {
			continue
		}

		if e.matchesMapping(packetMatch, mapping) {
			newMapping := e.createNATMapping(packetMatch, mapping)
			if newMapping != nil {
				// Store both directions
				e.activeNAT[newMapping.OriginalKey()] = newMapping
				e.activeNAT[newMapping.ReverseKey()] = newMapping
				return newMapping.NewSrcIP, newMapping.NewSrcPort, newMapping.NewDstIP, newMapping.NewDstPort, true
			}
		}
	}

	// No NAT applied
	return srcIP, srcPort, dstIP, dstPort, false
}

// matchesMapping checks if a packet matches a NAT mapping
func (e *Engine) matchesMapping(packet PacketMatch, mapping Mapping) bool {
	// Check protocol
	if mapping.Protocol != ProtoAny && mapping.Protocol != packet.Protocol {
		return false
	}

	// Check source network
	if !e.networkContains(mapping.Source, packet.SourceIP) {
		return false
	}

	// Check destination network
	if !e.networkContains(mapping.Destination, packet.DestIP) {
		return false
	}

	// Check source port
	if !e.portInRange(mapping.OrigPort, packet.SourcePort) {
		return false
	}

	// Check destination port
	if !e.portInRange(mapping.OrigPort, packet.DestPort) {
		return false
	}

	return true
}

// networkContains checks if a network contains an IP
func (e *Engine) networkContains(network Network, ip net.IP) bool {
	if network.IP != nil {
		return network.IP.Equal(ip)
	}
	if network.Net != nil {
		return network.Net.Contains(ip)
	}
	return true // If both are nil, matches any
}

// portInRange checks if a port is in a range
func (e *Engine) portInRange(portRange PortRange, port uint16) bool {
	return port >= portRange.Start && port <= portRange.End
}

// createNATMapping creates a new NAT mapping based on a configured mapping
func (e *Engine) createNATMapping(packet PacketMatch, mapping Mapping) *NATMapping {
	natMapping := &NATMapping{
		OriginalSrcIP:   packet.SourceIP,
		OriginalSrcPort: packet.SourcePort,
		OriginalDstIP:   packet.DestIP,
		OriginalDstPort: packet.DestPort,
		Protocol:        packet.Protocol,
		Created:         time.Now(),
		LastSeen:        time.Now(),
		Timeout:         24 * time.Hour, // Should be configurable based on protocol
	}

	switch mapping.Type {
	case SNAT:
		natMapping.NewSrcIP = mapping.NewIP
		natMapping.NewSrcPort = mapping.NewPort.Start // Simplified - should allocate dynamically for multiple connections
		natMapping.NewDstIP = packet.DestIP
		natMapping.NewDstPort = packet.DestPort
	case DNAT:
		natMapping.NewSrcIP = packet.SourceIP
		natMapping.NewSrcPort = packet.SourcePort
		natMapping.NewDstIP = mapping.NewIP
		natMapping.NewDstPort = mapping.NewPort.Start // Simplified - should allocate dynamically
	case PortForward:
		natMapping.NewSrcIP = packet.SourceIP
		natMapping.NewSrcPort = packet.SourcePort
		natMapping.NewDstIP = mapping.NewIP
		natMapping.NewDstPort = mapping.NewPort.Start
	case Masquerade:
		// Similar to SNAT but uses the interface's IP
		// This would be implemented based on the actual interface
		natMapping.NewSrcIP = mapping.NewIP
		natMapping.NewSrcPort = e.portAllocator.Allocate() // Allocate a new port
		natMapping.NewDstIP = packet.DestIP
		natMapping.NewDstPort = packet.DestPort
	}

	return natMapping
}

// cleanupLoop periodically removes expired NAT mappings
func (e *Engine) cleanupLoop() {
	for {
		select {
		case <-e.cleanupTicker.C:
			e.cleanupExpired()
		case <-e.done:
			return
		}
	}
}

// cleanupExpired removes all expired NAT mappings
func (e *Engine) cleanupExpired() {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	for key, natMapping := range e.activeNAT {
		if natMapping.IsExpired() {
			delete(e.activeNAT, key)
			// Also delete the reverse mapping if it exists
			delete(e.activeNAT, natMapping.ReverseKey())
		}
	}
}

// Stop stops the NAT engine and cleans up resources
func (e *Engine) Stop() {
	e.cleanupTicker.Stop()
	close(e.done)

	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.activeNAT = make(map[string]*NATMapping)
	e.mappings = make(map[string]Mapping)
}

// GetStats returns NAT statistics
func (e *Engine) GetStats() map[string]interface{} {
	e.mutex.RLock()
	defer e.mutex.RUnlock()

	stats := make(map[string]interface{})
	stats["total_mappings"] = len(e.mappings)
	stats["active_nat_entries"] = len(e.activeNAT)

	return stats
}

// PacketMatch represents a packet to match against NAT rules
type PacketMatch struct {
	SourceIP   net.IP
	SourcePort uint16
	DestIP     net.IP
	DestPort   uint16
	Protocol   Protocol
}

// PortAllocator manages dynamic port allocation
type PortAllocator struct {
	startPort uint16
	endPort   uint16
	current   uint16
	mutex     sync.Mutex
	used      map[uint16]bool
}

// NewPortAllocator creates a new port allocator
func NewPortAllocator(start, end uint16) *PortAllocator {
	return &PortAllocator{
		startPort: start,
		endPort:   end,
		current:   start,
		used:      make(map[uint16]bool),
	}
}

// Allocate allocates a new port
func (p *PortAllocator) Allocate() uint16 {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	for i := uint16(0); i <= p.endPort-p.startPort; i++ {
		port := p.startPort + ((p.current - p.startPort + i) % (p.endPort - p.startPort + 1))
		if !p.used[port] {
			p.used[port] = true
			p.current = port + 1
			return port
		}
	}

	// If we can't find an available port, return 0 (should handle this better in production)
	return 0
}

// Release releases a port back to the pool
func (p *PortAllocator) Release(port uint16) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	if port >= p.startPort && port <= p.endPort {
		delete(p.used, port)
	}
}