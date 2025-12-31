package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/user/firewall-engine/internal/packet"
	"github.com/user/firewall-engine/pkg/connection"
	"github.com/user/firewall-engine/pkg/dpi"
	"github.com/user/firewall-engine/pkg/logger"
	"github.com/user/firewall-engine/pkg/nat"
	"github.com/user/firewall-engine/pkg/rule"
)

var (
	configFile = flag.String("config", "config.yaml", "Path to configuration file")
)

func main() {
	flag.Parse()

	// Initialize logger
	logWriter := logger.NewStructuredLogger()
	defer logWriter.Close()

	// Load configuration
	config, err := loadConfig(*configFile)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Initialize components
	connTracker := connection.NewTracker()
	ruleEngine := rule.NewEngine(config.Rules)
	natEngine := nat.NewEngine(config.NAT)
	dpiEngine := dpi.NewInspector(config.DPI)

	// Initialize packet processor
	processor := packet.NewProcessor(
		connTracker,
		ruleEngine,
		natEngine,
		dpiEngine,
		logWriter,
	)

	// Set up signal handling for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Start packet processing
	go func() {
		if err := processor.Start(ctx, config.Interface); err != nil {
			log.Printf("Packet processor error: %v", err)
		}
	}()

	// Wait for shutdown signal
	<-sigChan
	fmt.Println("\nShutting down firewall...")
	cancel()

	// Wait for graceful shutdown
	processor.Stop()
}

func loadConfig(path string) (*Config, error) {
	// Placeholder for configuration loading
	// In a real implementation, this would load from YAML/JSON
	return &Config{
		Interface: "eth0",
		Rules:     []rule.Rule{}, // Default empty rules
		NAT:       nat.Config{},  // Default NAT config
		DPI:       dpi.Config{},  // Default DPI config
	}, nil
}

// Config represents the firewall configuration
type Config struct {
	Interface string
	Rules     []rule.Rule
	NAT       nat.Config
	DPI       dpi.Config
}