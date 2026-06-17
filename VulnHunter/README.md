# Advanced Penetration Testing Framework

A comprehensive penetration testing framework with automated vulnerability scanning, Metasploit integration, report generation, and multi-target scheduling.

## Features

- **Automated Vulnerability Scanning**
  - NMAP-based port scanning
  - Service detection and version identification
  - NSE script integration for vulnerability detection
  - Support for quick, full, and stealth scans
  - Multi-target concurrent scanning

- **Metasploit Integration**
  - RPC API connectivity
  - Exploit search and execution
  - Session management
  - Auto-exploit based on service detection
  - Payload generation

- **Report Generation**
  - PDF, HTML, and JSON formats
  - Risk scoring with CVSS integration
  - Executive and technical summaries
  - Vulnerability categorization
  - Remediation recommendations

- **Multi-Target Scheduling**
  - Task scheduling (once, interval, daily, weekly)
  - Priority-based execution
  - Concurrent task management
  - Automatic retry on failure
  - Task persistence

## Installation

### Prerequisites

- Python 3.8+
- NMAP (installed and in PATH)
- Metasploit Framework (for exploit integration)

### Setup

1. Clone the repository:
```bash
cd "c:/Users/lwpda/3D Objects/windsurf02"
```

2. Install Python dependencies:
```bash
pip install -r requirements.txt
```

3. Configure the framework:
```bash
# Edit config.yaml to set your preferences
# Update Metasploit RPC credentials
# Configure scanner settings
```

4. Start Metasploit RPC server (if using exploit features):
```bash
msfrpcd -P your_password -U msf
```

5. Run the framework:
```bash
python framework.py
```

The web UI will be available at `http://localhost:5000`

## Configuration

Edit `config.yaml` to customize:

- **Metasploit RPC**: Host, port, username, password
- **Scanner**: NMAP path, default ports, timeout, thread count
- **Reports**: Output directory, formats, risk thresholds
- **Scheduler**: Max concurrent scans, intervals, retry attempts
- **Database**: Type and path
- **Logging**: Level, file location

## Usage

### Web Interface

Access the web UI at `http://localhost:5000` for:

- Starting vulnerability scans
- Managing Metasploit exploits
- Scheduling automated tasks
- Generating reports
- Monitoring active sessions

### API Endpoints

#### Scanner
- `POST /api/scan` - Start single target scan
- `POST /api/scan/multiple` - Start multi-target scan
- `POST /api/scan/quick` - Start quick scan

#### Metasploit
- `POST /api/metasploit/connect` - Connect to RPC
- `POST /api/metasploit/exploits/search` - Search exploits
- `POST /api/metasploit/exploits/execute` - Execute exploit
- `POST /api/metasploit/auto-exploit` - Auto-exploit target
- `GET /api/metasploit/sessions` - List sessions
- `POST /api/metasploit/sessions/<id>/command` - Execute command
- `POST /api/metasploit/sessions/<id>/kill` - Kill session

#### Reports
- `POST /api/reports/generate` - Generate report
- `GET /api/reports/<filename>` - Download report

#### Scheduler
- `POST /api/scheduler/tasks` - Add task
- `GET /api/scheduler/tasks` - List tasks
- `GET /api/scheduler/tasks/<id>` - Get task
- `DELETE /api/scheduler/tasks/<id>` - Delete task
- `POST /api/scheduler/tasks/<id>/cancel` - Cancel task
- `GET /api/scheduler/statistics` - Get statistics

## Project Structure

```
windsurf02/
├── api/
│   ├── __init__.py
│   └── server.py              # Flask REST API
├── core/
│   ├── __init__.py
│   ├── scanner.py             # Vulnerability scanner
│   ├── metasploit_wrapper.py  # Metasploit integration
│   ├── report_generator.py    # Report generation
│   └── scheduler.py           # Task scheduler
├── web/
│   └── templates/
│       └── index.html         # Web UI
├── data/                      # Database and task storage
├── reports/                   # Generated reports
├── logs/                      # Application logs
├── config.yaml                # Configuration file
├── requirements.txt           # Python dependencies
├── framework.py               # Main entry point
└── README.md                  # This file
```

## Security Considerations

⚠️ **Important**: This framework is designed for authorized penetration testing only.

- Use only on systems you have explicit permission to test
- Ensure proper authorization before scanning
- Follow responsible disclosure practices
- Comply with local laws and regulations
- Secure the framework interface (authentication recommended for production)

## License

This framework is provided for educational and authorized security testing purposes.

## Troubleshooting

### NMAP not found
Ensure NMAP is installed and added to system PATH.

### Metasploit connection failed
- Verify Metasploit RPC server is running
- Check credentials in config.yaml
- Ensure firewall allows connection to RPC port

### Scan timeouts
Increase `scan_timeout` in config.yaml for large networks.

### Report generation fails
Check that output directory exists and is writable.

## Development

To extend the framework:

1. Add new scanner modules in `core/scanner.py`
2. Implement additional exploit handlers in `core/metasploit_wrapper.py`
3. Create custom report templates in `core/report_generator.py`
4. Add new API endpoints in `api/server.py`
5. Extend web UI in `web/templates/index.html`

## Support

For issues and questions, refer to the inline documentation in the source code.
