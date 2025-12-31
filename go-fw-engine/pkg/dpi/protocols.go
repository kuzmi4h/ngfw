package dpi

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
)

// HTTPRequest contains HTTP request information extracted by DPI
type HTTPRequest struct {
	Method       string
	URL          string
	Host         string
	UserAgent    string
	ContentType  string
	ContentLength int64
}

// TLSInfo contains TLS/SSL information extracted by DPI
type TLSInfo struct {
	ServerName string // SNI (Server Name Indication)
	Version    uint16
	Cipher     uint16
}

// InspectHTTP inspects HTTP traffic and extracts relevant information
func InspectHTTP(data []byte) (*HTTPRequest, error) {
	// Check if data starts with a valid HTTP method
	methods := []string{"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "CONNECT"}
	
	isHTTP := false
	for _, method := range methods {
		if bytes.HasPrefix(data, []byte(method+" ")) {
			isHTTP = true
			break
		}
	}
	
	if !isHTTP {
		return nil, fmt.Errorf("not an HTTP request")
	}
	
	// Parse the HTTP request
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		return nil, err
	}
	
	httpReq := &HTTPRequest{
		Method:       req.Method,
		URL:          req.URL.String(),
		Host:         req.Host,
		UserAgent:    req.Header.Get("User-Agent"),
		ContentType:  req.Header.Get("Content-Type"),
		ContentLength: req.ContentLength,
	}
	
	return httpReq, nil
}

// InspectTLS inspects TLS traffic and extracts relevant information
func InspectTLS(data []byte) (*TLSInfo, error) {
	// Check if it's a TLS client hello
	if len(data) < 5 {
		return nil, fmt.Errorf("data too short for TLS")
	}
	
	// TLS record type (first byte)
	recordType := data[0]
	if recordType != 0x16 { // Handshake
		return nil, fmt.Errorf("not a TLS handshake")
	}
	
	// Check protocol version (bytes 1-2)
	// For a client hello, we expect TLS 1.0, 1.1, 1.2, or 1.3
	
	// Skip to handshake structure (bytes 5-9 contain handshake header)
	if len(data) < 42 { // Minimum size for client hello with SNI
		return nil, fmt.Errorf("data too short for TLS client hello")
	}
	
	// Handshake type (byte 5)
	handshakeType := data[5]
	if handshakeType != 0x01 { // Client Hello
		return nil, fmt.Errorf("not a TLS client hello")
	}
	
	// Extract SNI from Client Hello
	sni, err := extractSNI(data)
	if err != nil {
		return nil, err
	}
	
	tlsInfo := &TLSInfo{
		ServerName: sni,
		Version:    (uint16(data[1]) << 8) | uint16(data[2]),
	}
	
	return tlsInfo, nil
}

// extractSNI extracts the Server Name Indication from a TLS Client Hello
func extractSNI(data []byte) (string, error) {
	// Skip record header (5 bytes) and handshake header (4 bytes)
	offset := 9
	
	// Skip client version (2 bytes) and random (32 bytes)
	offset += 34
	
	// Skip session ID (1 byte length + session ID)
	if offset >= len(data) {
		return "", fmt.Errorf("insufficient data for session ID")
	}
	sessionIDLen := int(data[offset])
	offset += 1 + sessionIDLen
	
	// Skip cipher suites (2 bytes length + cipher suites)
	if offset >= len(data) {
		return "", fmt.Errorf("insufficient data for cipher suites")
	}
	cipherSuitesLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2 + cipherSuitesLen
	
	// Skip compression methods (1 byte length + compression methods)
	if offset >= len(data) {
		return "", fmt.Errorf("insufficient data for compression methods")
	}
	compressionMethodsLen := int(data[offset])
	offset += 1 + compressionMethodsLen
	
	// Check for extensions
	if offset+2 > len(data) {
		return "", fmt.Errorf("insufficient data for extensions length")
	}
	extensionsLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2
	
	endOffset := offset + extensionsLen
	if endOffset > len(data) {
		endOffset = len(data)
	}
	
	// Parse extensions
	for offset < endOffset {
		if offset+4 > len(data) {
			break // Not enough data for extension header
		}
		
		extType := int(data[offset])<<8 | int(data[offset+1])
		extLen := int(data[offset+2])<<8 | int(data[offset+3])
		offset += 4
		
		if extType == 0 { // SNI extension
			return parseSNIExtension(data[offset : offset+extLen])
		}
		
		offset += extLen
	}
	
	return "", fmt.Errorf("no SNI extension found")
}

// parseSNIExtension parses the SNI extension data
func parseSNIExtension(data []byte) (string, error) {
	if len(data) < 3 {
		return "", fmt.Errorf("SNI extension data too short")
	}
	
	// Server Name List length (2 bytes)
	listLen := int(data[0])<<8 | int(data[1])
	
	offset := 2
	if offset >= len(data) {
		return "", fmt.Errorf("insufficient data for server name list")
	}
	
	// First entry type (1 byte)
	nameType := data[offset]
	if nameType != 0 { // Hostname
		return "", fmt.Errorf("unsupported name type in SNI")
	}
	
	offset++
	if offset+2 > len(data) {
		return "", fmt.Errorf("insufficient data for server name length")
	}
	
	// Hostname length (2 bytes)
	hostLen := int(data[offset])<<8 | int(data[offset+1])
	offset += 2
	
	if offset+hostLen > len(data) {
		return "", fmt.Errorf("insufficient data for server name")
	}
	
	hostname := string(data[offset : offset+hostLen])
	return hostname, nil
}

// IsDomainBlocked checks if a domain is in the blocked list
func IsDomainBlocked(domain string, blockedDomains []string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	
	for _, blockedDomain := range blockedDomains {
		blockedDomain = strings.ToLower(strings.TrimSpace(blockedDomain))
		
		// Exact match
		if domain == blockedDomain {
			return true
		}
		
		// Subdomain match (e.g., "sub.blocked.com" matches "*.blocked.com")
		if strings.HasPrefix(blockedDomain, "*.") {
			parentDomain := blockedDomain[2:] // Remove "*."
			if strings.HasSuffix(domain, "."+parentDomain) || domain == parentDomain {
				return true
			}
		}
	}
	
	return false
}