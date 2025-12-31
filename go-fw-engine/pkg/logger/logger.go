package logger

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// LogLevel represents the logging level
type LogLevel int

const (
	Debug LogLevel = iota
	Info
	Warn
	Error
)

// FlowAction represents the action taken on a flow
type FlowAction string

const (
	AllowAction FlowAction = "allow"
	DenyAction  FlowAction = "deny"
)

// FlowLog represents a flow log entry
type FlowLog struct {
	Timestamp    time.Time   `json:"timestamp"`
	Action       FlowAction  `json:"action"`
	SourceIP     string      `json:"src_ip"`
	DestIP       string      `json:"dst_ip"`
	SourcePort   uint16      `json:"src_port,omitempty"`
	DestPort     uint16      `json:"dst_port,omitempty"`
	Protocol     string      `json:"proto"`
	RuleID       string      `json:"rule_id"`
	ConnectionID string      `json:"conn_id,omitempty"`
	Message      string      `json:"message,omitempty"`
	Bytes        uint64      `json:"bytes,omitempty"`
	Packets      uint64      `json:"packets,omitempty"`
	DPIResult    interface{} `json:"dpi_result,omitempty"`
}

// StructuredLogger provides structured logging
type StructuredLogger struct {
	file   *os.File
	mutex  sync.Mutex
	closed bool
}

// NewStructuredLogger creates a new structured logger
func NewStructuredLogger() *StructuredLogger {
	// By default, log to stdout
	return &StructuredLogger{
		file: os.Stdout,
	}
}

// NewStructuredLoggerWithFile creates a new structured logger with a file
func NewStructuredLoggerWithFile(filename string) (*StructuredLogger, error) {
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}

	return &StructuredLogger{
		file: file,
	}, nil
}

// LogFlow logs a flow event
func (l *StructuredLogger) LogFlow(logEntry FlowLog) error {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	if l.closed {
		return fmt.Errorf("logger is closed")
	}

	// Add timestamp if not set
	if logEntry.Timestamp.IsZero() {
		logEntry.Timestamp = time.Now().UTC()
	}

	data, err := json.Marshal(logEntry)
	if err != nil {
		return err
	}

	// Write JSON log entry followed by newline
	_, err = l.file.Write(append(data, '\n'))
	return err
}

// Log allows logging of general messages with level
func (l *StructuredLogger) Log(level LogLevel, message string, fields map[string]interface{}) error {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	if l.closed {
		return fmt.Errorf("logger is closed")
	}

	logEntry := map[string]interface{}{
		"timestamp": time.Now().UTC(),
		"level":     level.String(),
		"message":   message,
	}

	// Add additional fields
	for k, v := range fields {
		logEntry[k] = v
	}

	data, err := json.Marshal(logEntry)
	if err != nil {
		return err
	}

	// Write JSON log entry followed by newline
	_, err = l.file.Write(append(data, '\n'))
	return err
}

// Close closes the logger
func (l *StructuredLogger) Close() error {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	if l.closed {
		return nil
	}

	var err error
	if l.file != os.Stdout && l.file != os.Stderr {
		err = l.file.Close()
	}

	l.closed = true
	return err
}

// String returns string representation of log level
func (l LogLevel) String() string {
	switch l {
	case Debug:
		return "DEBUG"
	case Info:
		return "INFO"
	case Warn:
		return "WARN"
	case Error:
		return "ERROR"
	default:
		return "UNKNOWN"
	}
}