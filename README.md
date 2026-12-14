# Zero Station

**Turn your Mac into a VM cluster. Spin up, use, destroy.**

Zero Station is an ephemeral VM orchestrator for Apple Silicon. It uses [Tart](https://tart.run) to clone, boot, and delete native Linux and macOS VMs on demand. Every VM has a time-to-live and is destroyed when it runs out, and every create and destroy is written to a hash-chained audit log.

Spin up an isolated VM for your AI model, another for a web server, another for a risky test. When you're done, or when the TTL runs out, it's deleted.

## Quick start

```bash
brew install cirruslabs/cli/tart
pip install fastapi uvicorn          # or: pipx install . (gives you the `zs` command)

python zero_station.py serve         # http://127.0.0.1:9090
```

In another terminal:

```bash
python zero_station.py create                 # Ubuntu, 4 GB, 4 CPU, 4-hour TTL
python zero_station.py ls
python zero_station.py ssh zs-default-1a2b3c4d   # password: admin
python zero_station.py rm  zs-default-1a2b3c4d
```

The first create downloads the base image (a few GB). After that, a VM is up in seconds because Tart clones are copy-on-write.

## Commands

```
zs serve                          start the server
zs create [template] [--name N] [--ttl MIN]
zs ls                             running VMs, IPs, expiry
zs ssh <vm>                       ssh into a VM
zs rm <vm>                        destroy a VM now
zs templates
zs audit [--verify]
```

## Templates

| Template | OS | RAM | CPU | Network |
|----------|----|-----|-----|---------|
| `default` | Linux | 4 GB | 4 | shared |
| `ai-dev` | Linux | 16 GB | 8 | shared |
| `web-server` | Linux | 2 GB | 2 | shared |
| `build-agent` | Linux | 8 GB | 6 | shared |
| `sandbox` | Linux | 2 GB | 2 | softnet |
| `macos` | macOS 27 Golden Gate | 8 GB | 4 | shared |

Edit `VM_TEMPLATES` in `zero_station.py` to add your own. Each template picks an image, memory (in MB), CPUs, and a network mode.

**macOS limit:** Apple's license and Virtualization.framework allow **two macOS VMs at a time per Mac**. Zero Station enforces it and counts macOS VMs you started yourself. Linux VMs have no such limit, only RAM and CPU.

## Networking

- **shared** is Tart's default NAT. The VM can reach the internet, your LAN, and the host.
- **softnet** uses Tart's [Softnet](https://github.com/cirruslabs/softnet) packet filter. The VM can reach the internet and the host's vmnet gateway, but **not your LAN or other private addresses** unless you list CIDRs in the template's `allow`. It is not an air gap: the host is still reachable through the gateway.

  Softnet needs root. One-time setup:

  ```bash
  sudo chown root:wheel "$(realpath "$(which softnet)")"
  sudo chmod u+s "$(realpath "$(which softnet)")"
  ```

## What "ephemeral" means here

- Every VM is cloned fresh from its template image, so there's no configuration drift between runs.
- Every VM has a TTL (default 4 hours, `--ttl` to change, max 7 days). A background reaper destroys it when it expires.
- If the server crashes or the Mac reboots, the next start destroys any leftover `zs-` VMs, so nothing outlives the server.
- Destroy means `tart delete`: the VM's disk files are removed. That is ordinary file deletion, not a secure wipe. APFS snapshots or Time Machine may still hold copies. If that matters for your use case, exclude `~/.tart` from backups.

## Safety

- **Zero Station only touches VMs it created.** Its VMs are all named `zs-…`, and it refuses to stop or delete anything else, so your own Tart VMs and base images are safe.
- **Loopback by default.** The server listens on `127.0.0.1`. To expose it on your network, set `ZS_HOST=0.0.0.0` **and** `ZS_TOKEN`; it refuses to start on a non-loopback address without a token.
- With a token, API clients send `Authorization: Bearer $ZS_TOKEN`, and the dashboard opens at `/?token=…`.

## Audit log

Every create, destroy, expiry, orphan cleanup, and failure is appended to `~/.zero-station/audit_chain.json`. Each entry includes the hash of the one before it, so editing or deleting an old entry breaks the chain and `/audit` reports `"valid": false`.

It's a hash chain, not a blockchain. Someone with write access could rewrite the whole file with fresh hashes. If you need to detect that, record the `head` hash from `/audit` somewhere else (a ticket, a log server, a git commit) and compare later.

## API

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Dashboard |
| `GET` | `/health` | Health check (no token needed) |
| `GET` | `/templates` | Templates |
| `GET` | `/vms` | Running VMs with IP and SSH command |
| `GET` | `/vm/{name}` | One VM |
| `POST` | `/vm/create` | `{"template", "name", "ttl_minutes", "user"}` |
| `POST` | `/vm/{name}/destroy` | Destroy now (`/stop` still works) |
| `GET` | `/audit` | Audit log, validity, head hash |

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `ZS_HOST` | `127.0.0.1` | Listen address |
| `ZS_PORT` | `9090` | Server port |
| `ZS_TOKEN` | *(unset)* | API token; required off loopback |
| `ZS_URL` | `http://127.0.0.1:9090` | Server the `zs` client talks to |
| `ZS_DATA_DIR` | `~/.zero-station` | Audit log, sessions, VM logs |
| `ZS_TART_PATH` | `/opt/homebrew/bin/tart` | Tart binary |
| `ZS_LINUX_IMAGE` | `ghcr.io/cirruslabs/ubuntu:latest` | Linux base image |
| `ZS_MACOS_IMAGE` | `ghcr.io/cirruslabs/macos-golden-gate-base:latest` | macOS base image |
| `ZS_MAX_VMS` | `10` | Max concurrent VMs |
| `ZS_DEFAULT_TTL` | `240` | Default TTL, minutes |
| `ZS_MAX_TTL` | `10080` | Max TTL, minutes |

## Requirements

- Apple Silicon Mac (M1 or later)
- [Tart](https://tart.run)
- Python 3.10+, FastAPI, uvicorn
- Optional: [Softnet](https://github.com/cirruslabs/softnet) for the `sandbox` template

## Pairs well with

- [Cloxy](https://github.com/roygurner-gif/cloxy): memory and web access for the AI agents you run in these VMs
- [DefendR](https://github.com/roygurner-gif/defendr): SIEM + red team toolkit; spin up throwaway target VMs here and watch the attacks land on the dashboard (`pip install defendr`)

## License

MIT

## Author

Roy Gurner
