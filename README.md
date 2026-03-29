# Zero Station

**Turn your Mac Mini into a VM cluster. Spin up, use, destroy. No artifacts.**

Zero Station is an ephemeral VM orchestrator for Apple Silicon. It uses [Tart](https://tart.run) to create, manage, and destroy native macOS/Linux VMs on demand — with a blockchain audit trail for every action.

Spin up an isolated VM for your AI model. Another for your web server. Another for testing. When you're done, destroy it. Nothing persists. Clean slate every time.

## Quick Start

```bash
# Install dependencies
brew install cirruslabs/cli/tart
pip install fastapi uvicorn

# Pull a base VM template
tart clone ghcr.io/cirruslabs/macos-sequoia-base:latest

# Start Zero Station
python zero_station.py
```

Zero Station runs on `http://localhost:9090`.

## Usage

### Create a VM

```bash
curl -X POST http://localhost:9090/vm/create \
  -H "Content-Type: application/json" \
  -d '{"template": "ai-dev", "user": "roy"}'
```

### Destroy a VM

```bash
curl -X POST http://localhost:9090/vm/zs-ai-dev-a1b2c3d4/stop \
  -H "Content-Type: application/json" \
  -d '{"user": "roy"}'
```

### List VMs

```bash
curl http://localhost:9090/vms
```

### View audit trail

```bash
curl http://localhost:9090/audit
```

## Templates

| Template | RAM | CPU | Description |
|----------|-----|-----|-------------|
| `default` | 4G | 4 | General purpose workstation |
| `ai-dev` | 16G | 8 | AI/ML development with extra RAM |
| `web-server` | 2G | 2 | Lightweight web server |
| `build-agent` | 8G | 6 | CI/CD build environment |
| `sandbox` | 2G | 2 | Isolated sandbox — no host access |

Add your own templates by editing `VM_TEMPLATES` in `zero_station.py`.

## Why Ephemeral?

- **No cruft** — every VM starts fresh from a template
- **No cross-contamination** — services run in complete isolation
- **No forensic artifacts** — when the VM is destroyed, it's gone
- **No configuration drift** — rebuild instead of patching
- **Audit everything** — blockchain trail of every create/destroy action

## Use Cases

- **AI/ML isolation** — run your LLM in one VM, your RAG server in another, your web app in a third
- **Development sandboxes** — test risky changes without touching your main system
- **CI/CD agents** — ephemeral build agents that start clean every time
- **Security research** — analyze suspicious files in a disposable VM
- **Home lab** — turn one Mac Mini into a multi-VM server

## Blockchain Audit

Every action (create, stop, destroy) is logged to an append-only blockchain stored in `~/.zero-station/audit_chain.json`. The chain is hash-linked — tampering with any block invalidates the chain.

```bash
# Verify audit chain integrity
curl http://localhost:9090/audit
# Returns: {"valid": true, "chain_length": 42, "blocks": [...]}
```

## API

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Web UI dashboard |
| `GET` | `/health` | Health check |
| `GET` | `/vms` | List all VMs |
| `GET` | `/sessions` | Active sessions |
| `GET` | `/templates` | Available templates |
| `GET` | `/audit` | Blockchain audit trail |
| `POST` | `/vm/create` | Create and start a VM |
| `POST` | `/vm/{name}/stop` | Stop and destroy a VM |
| `GET` | `/vm/{name}/status` | VM status |

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `ZS_PORT` | `9090` | Server port |
| `ZS_DATA_DIR` | `~/.zero-station` | Data directory |
| `ZS_TART_PATH` | `/opt/homebrew/bin/tart` | Tart binary path |
| `ZS_BASE_TEMPLATE` | `macos-sequoia-base` | Base VM template |
| `ZS_VNC_BASE_PORT` | `5900` | Starting VNC port |
| `ZS_MAX_VMS` | `10` | Max concurrent VMs |

## Requirements

- macOS on Apple Silicon (M1/M2/M3/M4)
- [Tart](https://tart.run) — native VM manager for Apple Silicon
- Python 3.10+
- FastAPI + uvicorn

## Pairs Well With

- [Cloxy](https://github.com/roygurner-gif/cloxy) — give your VMs AI-powered web access and memory

## License

MIT

## Author

Roy Gurner — [roygurner.com](https://roygurner.com)
