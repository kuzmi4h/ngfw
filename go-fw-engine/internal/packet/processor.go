package packet

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/florianl/go-nfqueue"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/user/firewall-engine/pkg/connection"
	"github.com/user/firewall-engine/pkg/dpi"
	"github.com/user/firewall-engine/pkg/logger"
	"github.com/user/firewall-engine/pkg/nat"
	"github.com/user/firewall-engine/pkg/rule"
)

// Processor handles packet processing
type Processor struct {
	connTracker *connection.Tracker
	ruleEngine  *rule.Engine
	natEngine   *nat.Engine
	dpiEngine   *dpi.Inspector
	logWriter   *logger.StructuredLogger
	nfqueue     *nfqueue.Nfqueue
	verdictChan chan uint32
}

// NewProcessor creates a new packet processor
func NewProcessor(
	connTracker *connection.Tracker,
	ruleEngine *rule.Engine,
	natEngine *nat.Engine,
	dpiEngine *dpi.Inspector,
	logWriter *logger.StructuredLogger,
) *Processor {
	return &Processor{
		connTracker: connTracker,
		ruleEngine:  ruleEngine,
		natEngine:   natEngine,
		dpiEngine:   dpiEngine,
		logWriter:   logWriter,
		verdictChan: make(chan uint32, 1000), // Buffered channel for verdicts
	}
}

// Start starts the packet processor
func (p *Processor) Start(ctx context.Context, iface string) error {
	// Configure nfqueue
	config := nfqueue.Config{
		NfQueue:      0, // Use queue number 0
		MaxPackets:   1024,
		Copymode:     nfqueue.NfQnlCopyPacket, // Copy entire packet
		CopyRange:    0xffff, // Copy maximum bytes
		ReadTimeout:  100 * time.Millisecond,
		WriteTimeout: 100 * time.Millisecond,
	}

	nf, err := nfqueue.Open(&config)
	if err != nil {
		return fmt.Errorf("failed to open nfqueue: %v", err)
	}
	p.nfqueue = nf
	defer nf.Close()

	// Set callback for packet processing
	err = nf.RegisterWithErrorFunc(ctx, p.processPacket, func(err error) int {
		p.logWriter.Log(logger.Error, "nfqueue error", map[string]interface{}{
			"error": err.Error(),
		})
		return 0
	})
	if err != nil {
		return fmt.Errorf("failed to register nfqueue callback: %v", err)
	}

	// Block until context is cancelled
	<-ctx.Done()
	return nil
}

// processPacket processes a single packet
func (p *Processor) processPacket(nfAd *nfqueue.Attribute) int {
	if nfAd.Packet == nil {
		return 0 // Skip if no packet data
	}

	// Parse the packet using gopacket
	packet := gopacket.NewPacket(nfAd.Packet, layers.LayerTypeIPv4, gopacket.Default)
	if packet == nil {
		return 0 // Skip if packet parsing failed
	}

	// Extract network and transport layer information
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return 0 // Skip if not IPv4
	}
	ip, _ := ipLayer.(*layers.IPv4)

	var srcIP, dstIP net.IP
	var srcPort, dstPort uint16
	var protocol rule.Protocol

	// Determine protocol and extract ports
	transportLayer := packet.TransportLayer()
	if transportLayer != nil {
		srcIP = ip.SrcIP
		dstIP = ip.DstIP

		switch t := transportLayer.(type) {
		case *layers.TCP:
			srcPort = uint16(t.SrcPort)
			dstPort = uint16(t.DstPort)
			protocol = rule.ProtoTCP
		case *layers.UDP:
			srcPort = uint16(t.SrcPort)
			dstPort = uint16(t.DstPort)
			protocol = rule.ProtoUDP
		case *layers.ICMPv4:
			// For ICMP, we don't have ports, but we can still track the connection
			srcPort = 0
			dstPort = 0
			protocol = rule.ProtoICMP
		default:
			// For other protocols, we can still apply basic rules
			srcPort = 0
			dstPort = 0
			protocol = rule.ProtoAny
		}
	} else {
		// If no transport layer, still process with basic IP information
		srcIP = ip.SrcIP
		dstIP = ip.DstIP
		srcPort = 0
		dstPort = 0
		protocol = rule.ProtoAny
	}

	// Create connection tuple
	tuple := connection.Tuple{
		SrcIP:   srcIP,
		DstIP:   dstIP,
		SrcPort: srcPort,
		DstPort: dstPort,
		Proto:   connection.Protocol(ip.Protocol),
	}

	// Track the connection state
	conn := p.connTracker.Track(tuple, connection.Protocol(ip.Protocol))
	
	// Create packet match for rule evaluation
	packetMatch := rule.PacketMatch{
		SourceIP:   srcIP,
		DestIP:     dstIP,
		SourcePort: srcPort,
		DestPort:   dstPort,
		Protocol:   protocol,
	}

	// Evaluate against rules
	action, ruleID, err := p.ruleEngine.Evaluate(packetMatch)
	if err != nil {
		// Default to deny if there's an error in rule evaluation
		action = rule.Deny
		ruleID = "error_rule"
	}

	// Apply NAT if needed
	newSrcIP, newSrcPort, newDstIP, newDstPort, natApplied := p.natEngine.Process(
		srcIP, srcPort, dstIP, dstPort, nat.Protocol(protocol),
	)

	// Perform DPI inspection if needed
	var dpiResult interface{}
	if action == rule.Allow && len(nfAd.Packet) > 0 {
		// For now, we'll do basic inspection based on protocol
		// In a real implementation, we'd inspect more content
		if protocol == rule.ProtoTCP || protocol == rule.ProtoUDP {
			// Extract payload for inspection
			applicationLayer := packet.ApplicationLayer()
			if applicationLayer != nil {
				payload := applicationLayer.Payload()
				if len(payload) > 0 {
					result, err := p.dpiEngine.Inspect(payload, string(protocol))
					if err == nil && result.Blocked {
						action = rule.Deny
						ruleID = "dpi_block"
						dpiResult = result
					} else {
						dpiResult = result
					}
				}
			}
		}
	}

	// Log the flow
	flowLog := logger.FlowLog{
		Action:       logger.FlowAction(action),
		SourceIP:     srcIP.String(),
		DestIP:       dstIP.String(),
		SourcePort:   srcPort,
		DestPort:     dstPort,
		Protocol:     ip.Protocol.String(),
		RuleID:       ruleID,
		ConnectionID: tuple.Key(),
		Bytes:        uint64(len(nfAd.Packet)),
		DPIResult:    dpiResult,
	}

	if err := p.logWriter.LogFlow(flowLog); err != nil {
		// Log the error but continue processing
		p.logWriter.Log(logger.Error, "failed to log flow", map[string]interface{}{
			"error": err.Error(),
		})
	}

	// Determine verdict based on action
	var verdict uint32
	if action == rule.Allow {
		// If NAT was applied, we might need to modify the packet
		if natApplied {
			// In a real implementation, we would modify the packet here
			// For now, just allow it
		}
		verdict = nfqueue.NfAccept
	} else {
		verdict = nfqueue.NfDrop
	}

	// Send verdict back to kernel
	if nfAd.PacketID != nil {
		p.nfqueue.SetVerdict(*nfAd.PacketID, verdict)
	}

	return 0
}

// Stop stops the packet processor
func (p *Processor) Stop() {
	if p.nfqueue != nil {
		p.nfqueue.Close()
	}
	
	// Close the verdict channel
	close(p.verdictChan)
}

// GetStats returns processing statistics
func (p *Processor) GetStats() map[string]interface{} {
	stats := make(map[string]interface{})
	
	// Add connection tracker stats
	if p.connTracker != nil {
		stats["connection"] = p.connTracker.GetStats()
	}
	
	// Add NAT engine stats
	if p.natEngine != nil {
		stats["nat"] = p.natEngine.GetStats()
	}
	
	// Add rule engine stats
	if p.ruleEngine != nil {
		stats["rules"] = map[string]interface{}{
			"total_rules": len(p.ruleEngine.GetRules()),
		}
	}
	
	return stats
}