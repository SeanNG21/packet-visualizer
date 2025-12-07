# NFT Tracer - Kernel Packet Tracing Tool

Advanced eBPF-based packet tracing tool for Linux kernel networking stack and nftables.

## Features

- 🔍 **Full Packet Tracing**: Trace packets through entire kernel network stack
- 🎯 **NFTables Integration**: Monitor nftables rules evaluation and verdicts
- 📊 **Realtime Analytics**: Live pipeline visualization and statistics
- 🔥 **Drop Detection**: Identify where packets are dropped (layer + function)
- 🎨 **Web UI**: Modern React-based dashboard
- 🚀 **eBPF Powered**: Zero packet overhead, production-safe

## Quick Start

### Prerequisites

```bash
# Ubuntu/Debian
sudo apt install -y python3-bpfcc python3-pip
pip3 install -r requirements.txt

# Backend
cd backend && python3 app.py

# Frontend
cd frontend && npm install && npm start
```

### Start Tracing

```bash
# Web UI
http://localhost:3000

# API
curl -X POST http://localhost:5000/api/sessions \
  -H "Content-Type: application/json" \
  -d '{"mode": "full", "session_id": "my_trace"}'
```

## Architecture

```
backend/
├── app.py                   # Main Flask application
├── realtime_extension.py    # Realtime tracing engine
├── pipeline_model.py        # Network pipeline model
├── ebpf/                    # eBPF C programs
├── integrations/            # NFTables integration
├── discovery/               # Function discovery
└── scripts/                 # Utility scripts

frontend/
└── src/
    ├── components/          # React components
    └── pages/               # Main pages
```

## Trace Modes

| Mode | Description | Use Case |
|------|-------------|----------|
| `nft` | NFTables only | Monitor firewall rules |
| `full` | Complete trace | Debug packet path & drops |

## Filtering

Filter traffic before tracing:

```json
{
  "trace_filter": {
    "dst_port": 80,
    "src_ip": "192.168.1.100",
    "comm": "curl"
  }
}
```

## Key Files

- `app.py` - Core tracing engine (2593 lines)
- `realtime_extension.py` - Realtime processing (2692 lines)
- `pipeline_model.py` - Network stack model
- `ebpf/full_tracer.bpf.c` - eBPF tracing program
- `ebpf/nft_tracer.bpf.c` - NFTables eBPF program

## API Endpoints

```
POST   /api/sessions           # Create trace session
GET    /api/sessions/{id}      # Get session info
DELETE /api/sessions/{id}      # Stop session
GET    /api/sessions/{id}/export  # Export trace
POST   /api/nft/rules          # Add NFTables rule
```

## License

MIT

## Author

NFT Tracer Team
