package connection

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// State represents the state of a connection
type State int

const (
	New State = iota
	Established
	Related
	Invalid
)

func (s State) String() string {
	switch s {
	case New:
		return "NEW"
	case Established:
		return "ESTABLISHED"
	case Related:
		return "RELATED"
	case Invalid:
		return "INVALID"
	default:
		return "UNKNOWN"
	}
}

// Protocol represents the protocol of a connection
type Protocol uint8

const (
	TCP Protocol = 6
	UDP Protocol = 17
	ICMP Protocol = 1
)

// Tuple represents a 5-tuple identifying a connection
type Tuple struct {
	SrcIP   net.IP
	DstIP   net.IP
	SrcPort uint16
	DstPort uint16
	Proto   Protocol
}

// Key returns a string key for the tuple
func (t *Tuple) Key() string {
	return t.SrcIP.String() + ":" + t.DstIP.String() + ":" + 
		   fmt.Sprintf("%d", t.SrcPort) + ":" + fmt.Sprintf("%d", t.DstPort) + ":" + fmt.Sprintf("%d", t.Proto)
}

// Reverse returns the reverse tuple (swapping src and dst)
func (t *Tuple) Reverse() Tuple {
	return Tuple{
		SrcIP:   t.DstIP,
		DstIP:   t.SrcIP,
		SrcPort: t.DstPort,
		DstPort: t.SrcPort,
		Proto:   t.Proto,
	}
}

// Connection represents a tracked connection
type Connection struct {
	Forward  Tuple
	Reverse  Tuple
	State    State
	Created  time.Time
	LastSeen time.Time
	Timeout  time.Duration
	Lock     sync.RWMutex
}

// IsExpired checks if the connection has expired
func (c *Connection) IsExpired() bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return time.Since(c.LastSeen) > c.Timeout
}

// UpdateLastSeen updates the last seen time
func (c *Connection) UpdateLastSeen() {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.LastSeen = time.Now()
}

// SetState updates the connection state
func (c *Connection) SetState(state State) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.State = state
}