# Custom Stateful Firewall Architecture

## Overview
This firewall is designed to handle 1 Gbps sustained throughput using a hybrid approach with eBPF/XDP for performance-critical filtering and userspace rule processing for complex stateful inspection.

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                        Network Interface                        │
└─────────────────┬───────────────────────────────────────────────┘
                  │
                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                    eBPF/XDP Fast Path                           │
│  - Early packet filtering for basic rules                      │
│  - Pre-classification of traffic                               │
│  - Minimal processing, high performance                        │
└─────────────────┬───────────────────────────────────────────────┘
                  │
        ┌─────────▼─────────┐
        │  Fast Path Drop   │
        └───────────────────┘
                  │
        ┌─────────▼─────────┐
        │   Queue to Userspace (nfqueue)  │
        └─────────┬─────────┘
                  │
                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Go Firewall Engine                           │
│  - Stateful connection tracking                                 │
│  - Complex rule evaluation                                      │
│  - NAT processing                                               │
│  - DPI inspection                                               │
│  - Logging and statistics                                       │
└─────────────────┬───────────────────────────────────────────────┘
                  │
        ┌─────────▼─────────┐
        │   Control Plane   │
        │   (Flask Web UI)  │
        └───────────────────┘
```

## Core Components

### 1. Data Plane (Go)
- **eBPF/XDP Program**: Fast-path filtering for basic rules
- **nfqueue Handler**: Complex stateful processing in userspace
- **Connection Tracker**: TCP/UDP/ICMP state management
- **Rule Engine**: Top-down rule evaluation with shadow detection
- **NAT Engine**: SNAT/DNAT/port forwarding
- **DPI Module**: L7 content inspection
- **Logger**: Structured JSON logging

### 2. Control Plane (Python Flask)
- **Web UI**: Rule management, traffic monitoring
- **API**: Dynamic rule reloading
- **Authentication**: Secure access control
- **Russian Localization**: Full UI translation

## Data Flow

1. Packets arrive at network interface
2. eBPF/XDP performs fast-path filtering (whitelist high-priority rules)
3. Matching packets are queued to userspace via nfqueue
4. Go engine processes packets:
   - Connection tracking lookup/update
   - Rule evaluation with state awareness
   - NAT processing if applicable
   - DPI inspection when needed
   - Logging of actions
5. Verdict sent back to kernel (accept/drop/modify)

## Performance Considerations

- eBPF/XDP handles 80-90% of traffic in kernel space
- Userspace processing for complex stateful operations
- Connection tracking in shared memory between kernel/userspace
- Ring buffers for packet queuing
- CPU affinity for processing threads