package rule

import (
	"fmt"
	"strings"
	"sync"
)

// Engine represents the rule evaluation engine
type Engine struct {
	rules     []Rule
	mutex     sync.RWMutex
	shadowMap map[string][]string // Maps shadowed rule IDs to the rules that shadow them
}

// NewEngine creates a new rule engine
func NewEngine(rules []Rule) *Engine {
	engine := &Engine{
		rules:     make([]Rule, len(rules)),
		shadowMap: make(map[string][]string),
	}
	copy(engine.rules, rules)
	
	// Detect shadowed rules
	engine.detectShadows()
	
	return engine
}

// AddRule adds a rule to the engine
func (e *Engine) AddRule(rule Rule) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	
	e.rules = append(e.rules, rule)
	e.detectShadows()
}

// UpdateRule updates a rule in the engine
func (e *Engine) UpdateRule(id string, rule Rule) error {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	
	for i := range e.rules {
		if e.rules[i].ID == id {
			e.rules[i] = rule
			e.detectShadows()
			return nil
		}
	}
	
	return fmt.Errorf("rule with ID %s not found", id)
}

// RemoveRule removes a rule from the engine
func (e *Engine) RemoveRule(id string) error {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	
	for i := range e.rules {
		if e.rules[i].ID == id {
			// Remove the element
			e.rules = append(e.rules[:i], e.rules[i+1:]...)
			e.detectShadows()
			return nil
		}
	}
	
	return fmt.Errorf("rule with ID %s not found", id)
}

// Evaluate evaluates a packet against the rules
func (e *Engine) Evaluate(packet PacketMatch) (Action, string, error) {
	e.mutex.RLock()
	defer e.mutex.RUnlock()
	
	for _, rule := range e.rules {
		if !rule.Enabled {
			continue
		}
		
		if e.matchesRule(packet, rule) {
			return rule.Action, rule.ID, nil
		}
	}
	
	// Default action - deny
	return Deny, "default_deny", nil
}

// matchesRule checks if a packet matches a rule
func (e *Engine) matchesRule(packet PacketMatch, rule Rule) bool {
	// Check protocol
	if rule.Protocol != ProtoAny && Protocol(strings.ToLower(string(rule.Protocol))) != packet.Protocol {
		return false
	}
	
	// Check source IP
	if !rule.Source.Contains(packet.SourceIP) {
		return false
	}
	
	// Check destination IP
	if !rule.Destination.Contains(packet.DestIP) {
		return false
	}
	
	// Check source port (for TCP/UDP)
	if packet.Protocol == ProtoTCP || packet.Protocol == ProtoUDP {
		if !rule.SourcePort.Contains(packet.SourcePort) {
			return false
		}
		if !rule.DestPort.Contains(packet.DestPort) {
			return false
		}
	}
	
	return true
}

// GetRules returns all rules
func (e *Engine) GetRules() []Rule {
	e.mutex.RLock()
	defer e.mutex.RUnlock()
	
	result := make([]Rule, len(e.rules))
	copy(result, e.rules)
	return result
}

// GetShadowedRules returns the shadowed rules map
func (e *Engine) GetShadowedRules() map[string][]string {
	e.mutex.RLock()
	defer e.mutex.RUnlock()
	
	result := make(map[string][]string)
	for id, shadows := range e.shadowMap {
		result[id] = make([]string, len(shadows))
		copy(result[id], shadows)
	}
	return result
}

// detectShadows identifies rules that are shadowed by other rules
func (e *Engine) detectShadows() {
	e.shadowMap = make(map[string][]string)
	
	for i, rule1 := range e.rules {
		if !rule1.Enabled {
			continue
		}
		
		for j, rule2 := range e.rules {
			if i == j || !rule2.Enabled {
				continue
			}
			
			// Check if rule2 shadows rule1
			// rule2 shadows rule1 if:
			// 1. rule2 comes before rule1 (index j < i)
			// 2. rule2's conditions are broader than or equal to rule1's conditions
			// 3. rule2's action is deny (blocking rule1 from being reached)
			if j < i && rule2.Action == Deny && e.isBroaderOrEqual(rule2, rule1) {
				e.shadowMap[rule1.ID] = append(e.shadowMap[rule1.ID], rule2.ID)
			}
		}
	}
}

// isBroaderOrEqual checks if rule1's conditions are broader than or equal to rule2's
func (e *Engine) isBroaderOrEqual(rule1, rule2 Rule) bool {
	// Check protocol
	if rule1.Protocol != ProtoAny && rule1.Protocol != rule2.Protocol {
		return false
	}
	
	// Check source network
	if !e.isNetworkBroaderOrEqual(rule1.Source, rule2.Source) {
		return false
	}
	
	// Check destination network
	if !e.isNetworkBroaderOrEqual(rule1.Destination, rule2.Destination) {
		return false
	}
	
	// Check ports for TCP/UDP
	if (rule1.Protocol == ProtoTCP || rule1.Protocol == ProtoUDP) &&
	   (rule2.Protocol == ProtoTCP || rule2.Protocol == ProtoUDP) {
		if !e.isPortBroaderOrEqual(rule1.SourcePort, rule2.SourcePort) ||
		   !e.isPortBroaderOrEqual(rule1.DestPort, rule2.DestPort) {
			return false
		}
	}
	
	return true
}

// isNetworkBroaderOrEqual checks if net1 is broader than or equal to net2
func (e *Engine) isNetworkBroaderOrEqual(net1, net2 Network) bool {
	if net1.Net != nil && net2.Net != nil {
		// Both are CIDR, check if net1 contains net2
		return net1.Net.Contains(net2.Net.IP) || net1.Net.String() == net2.Net.String()
	}
	if net1.IP != nil && net2.IP != nil {
		// Both are single IPs
		return net1.IP.Equal(net2.IP)
	}
	if net1.Net != nil && net2.IP != nil {
		// net1 is CIDR, net2 is IP
		return net1.Net.Contains(net2.IP)
	}
	if net1.IP != nil && net2.Net != nil {
		// net1 is IP, net2 is CIDR - net1 cannot be broader than net2
		return false
	}
	
	// If net1 is "any" (both nil), it's broader than anything
	if net1.Net == nil && net1.IP == nil {
		return true
	}
	
	return false
}

// isPortBroaderOrEqual checks if port1 is broader than or equal to port2
func (e *Engine) isPortBroaderOrEqual(port1, port2 PortRange) bool {
	return port1.Start <= port2.Start && port1.End >= port2.End
}

// ReplaceRules replaces all rules with new ones
func (e *Engine) ReplaceRules(rules []Rule) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	
	e.rules = make([]Rule, len(rules))
	copy(e.rules, rules)
	e.detectShadows()
}

// GetRuleByID returns a rule by its ID
func (e *Engine) GetRuleByID(id string) (*Rule, error) {
	e.mutex.RLock()
	defer e.mutex.RUnlock()
	
	for _, rule := range e.rules {
		if rule.ID == id {
			return &rule, nil
		}
	}
	
	return nil, fmt.Errorf("rule with ID %s not found", id)
}