package dpi

import (
	"fmt"
	"strings"
)

// Config represents DPI configuration
type Config struct {
	BlockedDomains   []string `json:"blocked_domains" yaml:"blocked_domains"`
	EnabledProtocols []string `json:"enabled_protocols" yaml:"enabled_protocols"`
}

// Inspector performs deep packet inspection
type Inspector struct {
	config Config
}

// NewInspector creates a new DPI inspector
func NewInspector(config Config) *Inspector {
	return &Inspector{
		config: config,
	}
}

// Inspect inspects packet data and returns inspection results
func (d *Inspector) Inspect(data []byte, protocol string) (*InspectionResult, error) {
	result := &InspectionResult{
		Protocol: protocol,
		Matched:  false,
	}

	switch strings.ToLower(protocol) {
	case "http":
		httpReq, err := InspectHTTP(data)
		if err == nil {
			result.HTTP = httpReq
			result.Matched = true
			
			// Check if host is blocked
			if httpReq.Host != "" && IsDomainBlocked(httpReq.Host, d.config.BlockedDomains) {
				result.Blocked = true
				result.BlockReason = fmt.Sprintf("Domain %s is blocked", httpReq.Host)
			}
		}
	case "tls":
		tlsInfo, err := InspectTLS(data)
		if err == nil {
			result.TLS = tlsInfo
			result.Matched = true
			
			// Check if SNI host is blocked
			if tlsInfo.ServerName != "" && IsDomainBlocked(tlsInfo.ServerName, d.config.BlockedDomains) {
				result.Blocked = true
				result.BlockReason = fmt.Sprintf("Domain %s is blocked", tlsInfo.ServerName)
			}
		}
	}

	return result, nil
}

// IsBlockedDomain checks if a domain should be blocked
func (d *Inspector) IsBlockedDomain(domain string) bool {
	return IsDomainBlocked(domain, d.config.BlockedDomains)
}

// UpdateConfig updates the DPI configuration
func (d *Inspector) UpdateConfig(config Config) {
	d.config = config
}

// GetConfig returns the current DPI configuration
func (d *Inspector) GetConfig() Config {
	return d.config
}

// InspectionResult contains the results of packet inspection
type InspectionResult struct {
	Protocol    string
	HTTP        *HTTPRequest
	TLS         *TLSInfo
	Matched     bool
	Blocked     bool
	BlockReason string
}