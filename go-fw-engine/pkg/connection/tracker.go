package connection

import (
	"fmt"
	"sync"
	"time"
)

// Tracker manages connection state
type Tracker struct {
	connections map[string]*Connection
	mutex       sync.RWMutex
	cleanupTicker *time.Ticker
	done        chan struct{}
}

// NewTracker creates a new connection tracker
func NewTracker() *Tracker {
	tracker := &Tracker{
		connections: make(map[string]*Connection),
		cleanupTicker: time.NewTicker(30 * time.Second),
		done:        make(chan struct{}),
	}

	// Start cleanup goroutine
	go tracker.cleanupLoop()

	return tracker
}

// Track creates or updates a connection
func (t *Tracker) Track(tuple Tuple, protocol Protocol) *Connection {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	key := tuple.Key()
	conn, exists := t.connections[key]

	if !exists {
		// Create new connection
		conn = &Connection{
			Forward:  tuple,
			Reverse:  tuple.Reverse(),
			State:    New,
			Created:  time.Now(),
			LastSeen: time.Now(),
			Timeout:  t.getDefaultTimeout(protocol),
		}
		t.connections[key] = conn

		// Also track the reverse direction
		reverseKey := tuple.Reverse().Key()
		t.connections[reverseKey] = conn
	} else {
		// Update existing connection
		conn.UpdateLastSeen()
		if conn.State == New {
			conn.SetState(Established)
		}
	}

	return conn
}

// Get retrieves a connection by tuple
func (t *Tracker) Get(tuple Tuple) (*Connection, bool) {
	t.mutex.RLock()
	defer t.mutex.RUnlock()

	conn, exists := t.connections[tuple.Key()]
	if exists && conn.IsExpired() {
		return nil, false
	}
	return conn, exists
}

// Delete removes a connection
func (t *Tracker) Delete(tuple Tuple) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	key := tuple.Key()
	if conn, exists := t.connections[key]; exists {
		// Remove both directions
		delete(t.connections, key)
		delete(t.connections, conn.Reverse.Key())
	}
}

// cleanupLoop periodically removes expired connections
func (t *Tracker) cleanupLoop() {
	for {
		select {
		case <-t.cleanupTicker.C:
			t.cleanupExpired()
		case <-t.done:
			return
		}
	}
}

// cleanupExpired removes all expired connections
func (t *Tracker) cleanupExpired() {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	for key, conn := range t.connections {
		if conn.IsExpired() {
			delete(t.connections, key)
			// Also delete the reverse mapping if it exists
			delete(t.connections, conn.Reverse.Key())
		}
	}
}

// getDefaultTimeout returns the default timeout for a protocol
func (t *Tracker) getDefaultTimeout(protocol Protocol) time.Duration {
	switch protocol {
	case TCP:
		return 24 * time.Hour // Can be configurable based on TCP state
	case UDP:
		return 30 * time.Second
	case ICMP:
		return 30 * time.Second
	default:
		return 60 * time.Second
	}
}

// Stop stops the tracker and cleans up resources
func (t *Tracker) Stop() {
	t.cleanupTicker.Stop()
	close(t.done)
	
	// Clear all connections
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.connections = make(map[string]*Connection)
}

// GetStats returns connection statistics
func (t *Tracker) GetStats() map[string]interface{} {
	t.mutex.RLock()
	defer t.mutex.RUnlock()

	stats := make(map[string]interface{})
	stats["total_connections"] = len(t.connections) / 2 // Divide by 2 since we store both directions

	// Count by state
	stateCounts := make(map[State]int)
	for _, conn := range t.connections {
		// Only count each connection once (forward direction)
		if conn.Forward.Key() < conn.Reverse.Key() || 
		   (conn.Forward.Key() == conn.Reverse.Key() && conn.Forward.Proto <= conn.Reverse.Proto) {
			stateCounts[conn.State]++
		}
	}

	stateCountMap := make(map[string]int)
	for state, count := range stateCounts {
		stateCountMap[state.String()] = count
	}
	stats["state_counts"] = stateCountMap

	return stats
}