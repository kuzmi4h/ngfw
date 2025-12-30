# Nftables Web Interface Documentation

## Overview

This application provides a web-based interface to manage nftables firewall rules. It's similar to Suricata in concept but focused specifically on nftables management. The interface allows users to view, create, modify, and delete firewall rules through a browser interface.

## Features

- View current nftables rules
- Create new firewall rules
- Delete existing rules
- Manage tables and chains
- Real-time rule status

## Architecture

The application is built with:
- Flask (Python web framework)
- Bootstrap (Frontend CSS framework)
- nftables command-line utility

## Installation and Setup

1. Install required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Ensure nftables is installed on your system:
   ```bash
   sudo apt-get install nftables  # On Debian/Ubuntu
   # or
   sudo yum install nftables      # On RHEL/CentOS
   ```

3. Run the application:
   ```bash
   ./run.sh
   ```
   
   Or directly:
   ```bash
   cd app
   python3 app.py
   ```

## Usage

1. Access the web interface at `http://localhost:5000`
2. View existing tables, chains, and rules
3. Add new rules using the "Add Rule" button
4. Delete existing rules using the delete button on each rule card

## API Endpoints

- `GET /` - Main web interface
- `GET /api/tables` - Get all nftables tables
- `GET /api/table/<family>/<name>` - Get details for a specific table
- `GET /api/rules/<family>/<table_name>` - Get rules for a specific table
- `POST /api/add_rule` - Add a new rule
- `POST /api/delete_rule` - Delete a rule by handle

## Security Considerations

⚠️ **Warning**: This application executes nftables commands directly. In a production environment:
- Implement proper authentication and authorization
- Validate and sanitize all inputs
- Run with minimal required privileges
- Consider using a dedicated user account for the application

## Nftables Rule Syntax

When adding rules, use standard nftables syntax. Examples:
- `ip saddr 192.168.1.0/24 tcp dport 80 accept`
- `ip daddr 10.0.0.0/8 drop`
- `tcp dport { 22, 443, 80 } accept`

## Troubleshooting

- If you get permission errors, ensure the application has permission to execute nft commands (typically requires root or appropriate capabilities)
- Check that nftables is properly installed and running
- Verify that the nft command is available in the system PATH
- In containerized environments, you may need to run with appropriate privileges or capabilities to access nftables

## Limitations

- Currently only supports basic rule display and management
- Complex rule expressions may not display correctly
- No support for rule modification (only add/delete)
- No backup/restore functionality