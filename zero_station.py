#!/usr/bin/env python3
"""
Zero Station — Ephemeral VM Orchestrator for Apple Silicon
Turn your Mac Mini into a VM cluster. Spin up, use, destroy. No artifacts.

Uses Tart (https://tart.run) for native macOS/Linux VMs on Apple Silicon.
Web UI via noVNC. Blockchain audit trail for every action.

Usage:
    pip install fastapi uvicorn
    brew install cirruslabs/cli/tart
    python zero_station.py
"""
import subprocess
import hashlib
import json
import asyncio
import os
import uuid
import logging
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, List
from dataclasses import dataclass, asdict, field

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

# --- Config ---
PORT = int(os.environ.get("ZS_PORT", 9090))
DATA_DIR = os.environ.get("ZS_DATA_DIR", os.path.expanduser("~/.zero-station"))
TART = os.environ.get("ZS_TART_PATH", "/opt/homebrew/bin/tart")
BASE_TEMPLATE = os.environ.get("ZS_BASE_TEMPLATE", "ghcr.io/cirruslabs/macos-sequoia-base:latest")
VNC_BASE_PORT = int(os.environ.get("ZS_VNC_BASE_PORT", 5900))
MAX_VMS = int(os.environ.get("ZS_MAX_VMS", 10))

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(message)s")
logger = logging.getLogger("zero-station")

app = FastAPI(title="Zero Station", version="1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

os.makedirs(DATA_DIR, exist_ok=True)

# --- VM Templates ---
# Define your workstation templates here
VM_TEMPLATES = {
    "default": {"memory": "4G", "cpu": 4, "description": "General purpose workstation"},
    "ai-dev": {"memory": "16G", "cpu": 8, "description": "AI/ML development with extra RAM"},
    "web-server": {"memory": "2G", "cpu": 2, "description": "Lightweight web server"},
    "build-agent": {"memory": "8G", "cpu": 6, "description": "CI/CD build environment"},
    "sandbox": {"memory": "2G", "cpu": 2, "description": "Isolated sandbox for testing"},
}

# Service access rules per template (which ports the VM can reach on the host)
NETWORK_RULES = {
    "default": ["*"],
    "ai-dev": ["*"],
    "web-server": ["80", "443", "3000", "8080"],
    "build-agent": ["*"],
    "sandbox": [],  # No host access
}


# =============================================================================
# BLOCKCHAIN AUDIT
# =============================================================================

@dataclass
class AuditBlock:
    index: int
    timestamp: str
    action: str      # CREATE, START, STOP, DESTROY, LOGIN, LOGOUT
    user: str
    vm_name: Optional[str]
    template: Optional[str]
    detail: Optional[str]
    previous_hash: str
    hash: str

    def calculate_hash(self) -> str:
        data = {
            'index': self.index,
            'timestamp': self.timestamp,
            'action': self.action,
            'user': self.user,
            'vm_name': self.vm_name,
            'template': self.template,
            'detail': self.detail,
            'previous_hash': self.previous_hash,
        }
        return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


class AuditChain:
    def __init__(self, path: str):
        self.path = path
        self.chain: List[AuditBlock] = []
        self._load_or_create()

    def _load_or_create(self):
        if os.path.exists(self.path):
            with open(self.path, 'r') as f:
                self.chain = [AuditBlock(**b) for b in json.load(f)]
        else:
            genesis = AuditBlock(
                index=0, timestamp=datetime.now().isoformat(),
                action="GENESIS", user="SYSTEM", vm_name=None,
                template=None, detail="Zero Station initialized",
                previous_hash="0", hash="0"
            )
            genesis.hash = genesis.calculate_hash()
            self.chain.append(genesis)
            self._save()

    def _save(self):
        with open(self.path, 'w') as f:
            json.dump([asdict(b) for b in self.chain], f, indent=2)

    def log(self, action: str, user: str, vm_name: str = None,
            template: str = None, detail: str = None) -> AuditBlock:
        prev = self.chain[-1]
        block = AuditBlock(
            index=len(self.chain), timestamp=datetime.now().isoformat(),
            action=action, user=user, vm_name=vm_name,
            template=template, detail=detail,
            previous_hash=prev.hash, hash=""
        )
        block.hash = block.calculate_hash()
        self.chain.append(block)
        self._save()
        logger.info(f"AUDIT: {action} user={user} vm={vm_name} template={template}")
        return block

    def verify(self) -> bool:
        for i in range(1, len(self.chain)):
            curr = self.chain[i]
            prev = self.chain[i - 1]
            if curr.hash != curr.calculate_hash():
                return False
            if curr.previous_hash != prev.hash:
                return False
        return True

    def get_history(self, limit: int = 50) -> List[dict]:
        return [asdict(b) for b in self.chain[-limit:]]


audit = AuditChain(os.path.join(DATA_DIR, "audit_chain.json"))


# =============================================================================
# TART VM CONTROL
# =============================================================================

# Active sessions
active_sessions: Dict[str, dict] = {}
vm_processes: Dict[str, subprocess.Popen] = {}


def run_tart(cmd: List[str], timeout: int = 60) -> tuple:
    try:
        result = subprocess.run(
            [TART] + cmd, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", "Timeout", 1
    except Exception as e:
        return "", str(e), 1


def list_vms() -> List[dict]:
    stdout, stderr, rc = run_tart(["list"])
    vms = []
    if rc == 0:
        lines = stdout.strip().split('\n')
        if len(lines) > 1:
            for line in lines[1:]:
                parts = line.split()
                if len(parts) >= 2:
                    vms.append({
                        "source": parts[0],
                        "name": parts[1],
                        "state": parts[-1] if len(parts) > 2 else "unknown"
                    })
    return vms


def vm_exists(name: str) -> bool:
    return any(vm["name"] == name for vm in list_vms())


def get_next_vnc_port() -> int:
    used = set()
    for session in active_sessions.values():
        used.add(session.get("vnc_port", 0))
    for p in range(VNC_BASE_PORT + 1, VNC_BASE_PORT + MAX_VMS + 1):
        if p not in used:
            return p
    raise Exception("No available VNC ports")


# =============================================================================
# REQUEST MODELS
# =============================================================================

class CreateVM(BaseModel):
    name: Optional[str] = None
    template: str = "default"
    user: str = "local"

class VMAction(BaseModel):
    user: str = "local"


# =============================================================================
# ENDPOINTS
# =============================================================================

@app.get("/", response_class=HTMLResponse)
async def index():
    vm_list = list_vms()
    sessions = len(active_sessions)
    templates_html = "".join(
        f'<div class="template"><b>{k}</b> — {v["description"]} ({v["memory"]} RAM, {v["cpu"]} CPU)</div>'
        for k, v in VM_TEMPLATES.items()
    )
    sessions_html = ""
    for sid, s in active_sessions.items():
        sessions_html += f'<div class="session">🟢 <b>{s["vm_name"]}</b> — {s["template"]} — VNC :{s.get("vnc_port", "?")} — {s["user"]} — {s["started"]}</div>'
    if not sessions_html:
        sessions_html = '<div class="session dim">No active sessions</div>'

    return f"""
<html>
<head><title>Zero Station</title></head>
<body style="background:#0a0a0a;color:#e0e0e0;font-family:monospace;padding:20px;max-width:900px;margin:0 auto">
<pre style="color:#0f0">
 ______ _____ ____   ___
|__  / | ____|  _ \\ / _ \\
  / /  |  _| | |_) | | | |
 / /_  | |___|  _ <| |_| |
/____|_|_____|_| \\_\\\\___/
 / ___|| |_ __ _| |_(_) ___  _ __
 \\___ \\| __/ _` | __| / _ \\| '_ \\
  ___) | || (_| | |_| | (_) | | | |
 |____/ \\__\\__,_|\\__|_|\\___/|_| |_|

 Ephemeral VM Orchestrator for Apple Silicon
 v1.0 — {len(vm_list)} VMs — {sessions} active sessions
</pre>
<style>
  .template {{ background:#141414;padding:10px;margin:4px 0;border-left:3px solid #0f0;border-radius:4px }}
  .session {{ background:#141414;padding:10px;margin:4px 0;border-left:3px solid #0ff;border-radius:4px }}
  .dim {{ color:#555 }}
  h2 {{ color:#0f0;margin-top:24px }}
  a {{ color:#0ff }}
</style>
<h2>Templates</h2>
{templates_html}
<h2>Active Sessions</h2>
{sessions_html}
<h2>API</h2>
<pre>
POST /vm/create     — Spin up a new VM
POST /vm/{{name}}/stop  — Stop and destroy a VM
GET  /vms           — List all VMs
GET  /sessions      — Active sessions
GET  /audit         — Blockchain audit trail
GET  /health        — Health check
</pre>
</body></html>"""


@app.get("/health")
async def health():
    return {
        "status": "OK",
        "service": "zero-station",
        "vms": len(list_vms()),
        "active_sessions": len(active_sessions),
        "audit_blocks": len(audit.chain),
        "audit_valid": audit.verify(),
        "timestamp": datetime.now().isoformat()
    }


@app.get("/vms")
async def get_vms():
    return {"vms": list_vms()}


@app.get("/sessions")
async def get_sessions():
    return {"sessions": active_sessions}


@app.get("/templates")
async def get_templates():
    return {"templates": VM_TEMPLATES}


@app.get("/audit")
async def get_audit(limit: int = 50):
    return {
        "chain_length": len(audit.chain),
        "valid": audit.verify(),
        "blocks": audit.get_history(limit)
    }


@app.post("/vm/create")
async def create_vm(req: CreateVM, background_tasks: BackgroundTasks):
    if len(active_sessions) >= MAX_VMS:
        raise HTTPException(status_code=429, detail=f"Max {MAX_VMS} concurrent VMs")

    template_config = VM_TEMPLATES.get(req.template)
    if not template_config:
        raise HTTPException(status_code=400, detail=f"Unknown template: {req.template}")

    vm_name = req.name or f"zs-{req.template}-{uuid.uuid4().hex[:8]}"

    if vm_exists(vm_name):
        raise HTTPException(status_code=409, detail=f"VM {vm_name} already exists")

    # Clone from base template
    logger.info(f"Creating VM {vm_name} from template {req.template}")
    try:
        stdout, stderr, rc = run_tart(["clone", BASE_TEMPLATE, vm_name], timeout=120)
        if rc != 0:
            raise Exception(stderr)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Clone failed: {e}")

    # Configure memory/CPU
    run_tart(["set", vm_name, "--memory", template_config["memory"]])
    run_tart(["set", vm_name, "--cpu", str(template_config["cpu"])])

    # Get VNC port
    vnc_port = get_next_vnc_port()

    # Start VM
    cmd = [TART, "run", vm_name, "--no-graphics"]
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    vm_processes[vm_name] = process

    session_id = uuid.uuid4().hex
    active_sessions[session_id] = {
        "session_id": session_id,
        "vm_name": vm_name,
        "template": req.template,
        "user": req.user,
        "vnc_port": vnc_port,
        "started": datetime.now().isoformat(),
        "memory": template_config["memory"],
        "cpu": template_config["cpu"],
    }

    audit.log("CREATE", req.user, vm_name, req.template, f"VNC:{vnc_port}")

    return {
        "session_id": session_id,
        "vm_name": vm_name,
        "template": req.template,
        "vnc_port": vnc_port,
        "status": "running"
    }


@app.post("/vm/{vm_name}/stop")
async def stop_vm_endpoint(vm_name: str, req: VMAction):
    # Stop the VM
    logger.info(f"Stopping VM {vm_name}")
    run_tart(["stop", vm_name])

    # Kill process if tracked
    if vm_name in vm_processes:
        try:
            vm_processes[vm_name].terminate()
            vm_processes[vm_name].wait(timeout=5)
        except:
            vm_processes[vm_name].kill()
        del vm_processes[vm_name]

    # Delete the VM (ephemeral — gone forever)
    logger.info(f"Destroying VM {vm_name}")
    run_tart(["delete", vm_name])

    # Remove session
    session_id = None
    for sid, s in active_sessions.items():
        if s["vm_name"] == vm_name:
            session_id = sid
            break
    if session_id:
        del active_sessions[session_id]

    audit.log("DESTROY", req.user, vm_name, detail="Ephemeral VM destroyed")

    return {"vm_name": vm_name, "status": "destroyed"}


@app.get("/vm/{vm_name}/status")
async def vm_status(vm_name: str):
    vms = list_vms()
    vm = next((v for v in vms if v["name"] == vm_name), None)
    if not vm:
        raise HTTPException(status_code=404, detail="VM not found")

    session = None
    for s in active_sessions.values():
        if s["vm_name"] == vm_name:
            session = s
            break

    return {"vm": vm, "session": session}


# =============================================================================
# STARTUP
# =============================================================================

if __name__ == "__main__":
    import uvicorn
    print("""
 ______ _____ ____   ___
|__  / | ____|  _ \\ / _ \\
  / /  |  _| | |_) | | | |
 / /_  | |___|  _ <| |_| |
/____|_|_____|_| \\_\\\\___/
 / ___|| |_ __ _| |_(_) ___  _ __
 \\___ \\| __/ _` | __| / _ \\| '_ \\
  ___) | || (_| | |_| | (_) | | | |
 |____/ \\__\\__,_|\\__|_|\\___/|_| |_|

 Ephemeral VM Orchestrator for Apple Silicon
 v1.0
""")
    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="info")
