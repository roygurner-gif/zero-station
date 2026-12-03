#!/usr/bin/env python3
"""
Zero Station — Ephemeral VM Orchestrator for Apple Silicon
Turn your Mac into a VM cluster. Spin up, use, destroy.

Uses Tart (https://tart.run) for native macOS/Linux VMs on Apple Silicon.
Every create/destroy is recorded in a hash-chained audit log.

Usage:
    pip install fastapi uvicorn
    brew install cirruslabs/cli/tart
    python zero_station.py            # serve on 127.0.0.1:9090
    python zero_station.py --help     # CLI client commands
"""
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

__version__ = "1.2"

# --- Config ---
HOST = os.environ.get("ZS_HOST", "127.0.0.1")
PORT = int(os.environ.get("ZS_PORT", 9090))
TOKEN = os.environ.get("ZS_TOKEN", "")
DATA_DIR = os.environ.get("ZS_DATA_DIR", os.path.expanduser("~/.zero-station"))
TART = os.environ.get("ZS_TART_PATH", "/opt/homebrew/bin/tart")
LINUX_IMAGE = os.environ.get("ZS_LINUX_IMAGE", "ghcr.io/cirruslabs/ubuntu:latest")
MACOS_IMAGE = os.environ.get("ZS_MACOS_IMAGE", "ghcr.io/cirruslabs/macos-golden-gate-base:latest")
MAX_VMS = int(os.environ.get("ZS_MAX_VMS", 10))
DEFAULT_TTL_MIN = int(os.environ.get("ZS_DEFAULT_TTL", 240))
MAX_TTL_MIN = int(os.environ.get("ZS_MAX_TTL", 7 * 24 * 60))
REAP_INTERVAL = int(os.environ.get("ZS_REAP_INTERVAL", 30))

# Apple's macOS license and Virtualization.framework allow at most two
# concurrent macOS guests per host. Linux guests are not limited.
MACOS_GUEST_LIMIT = 2

# Every VM Zero Station creates starts with this prefix. Zero Station never
# stops or deletes a VM without it — your own Tart VMs are left alone.
PREFIX = "zs-"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(message)s")
logger = logging.getLogger("zero-station")

# --- VM Templates ---
# memory is in MB (what `tart set --memory` expects).
# network:
#   "shared"   default Tart NAT: internet, LAN, and the host.
#   "softnet"  Softnet packet filter: internet and the host's vmnet gateway
#              only; the LAN and other private ranges are blocked unless
#              listed in "allow" (CIDRs). Needs Softnet (brew install softnet).
VM_TEMPLATES = {
    "default": {"os": "linux", "image": LINUX_IMAGE, "memory": 4096, "cpu": 4,
                "network": "shared", "description": "General purpose Linux workstation"},
    "ai-dev": {"os": "linux", "image": LINUX_IMAGE, "memory": 16384, "cpu": 8,
               "network": "shared", "description": "AI/ML development with extra RAM"},
    "web-server": {"os": "linux", "image": LINUX_IMAGE, "memory": 2048, "cpu": 2,
                   "network": "shared", "description": "Lightweight web server"},
    "build-agent": {"os": "linux", "image": LINUX_IMAGE, "memory": 8192, "cpu": 6,
                    "network": "shared", "description": "CI/CD build environment"},
    "sandbox": {"os": "linux", "image": LINUX_IMAGE, "memory": 2048, "cpu": 2,
                "network": "softnet", "allow": [],
                "description": "Internet only, LAN blocked (Softnet)"},
    "macos": {"os": "macos", "image": MACOS_IMAGE, "memory": 8192, "cpu": 4,
              "network": "shared", "description": "macOS desktop (max 2 at once)"},
}

SSH_USER = {"linux": "admin", "macos": "admin"}  # cirruslabs images: admin/admin


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def atomic_write_json(path: str, obj) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


# =============================================================================
# AUDIT LOG (hash chain)
# =============================================================================

@dataclass
class AuditBlock:
    index: int
    timestamp: str
    action: str      # GENESIS, CREATE, DESTROY, EXPIRE, ORPHAN, FAIL
    user: str
    vm_name: Optional[str]
    template: Optional[str]
    detail: Optional[str]
    previous_hash: str
    hash: str

    def calculate_hash(self) -> str:
        data = {k: v for k, v in asdict(self).items() if k != "hash"}
        return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


class AuditChain:
    """Append-only log where each entry carries the hash of the one before it.

    Editing or deleting an old entry breaks every later link, so verify()
    catches it. Rewriting the *whole* file with fresh hashes would not be
    caught locally — record the head hash somewhere else if that matters.
    """

    def __init__(self, path: str):
        self.path = path
        self.chain: List[AuditBlock] = []
        self.lock = threading.Lock()
        if os.path.exists(path):
            with open(path) as f:
                self.chain = [AuditBlock(**b) for b in json.load(f)]
        else:
            genesis = AuditBlock(0, iso(utcnow()), "GENESIS", "SYSTEM", None, None,
                                 "Zero Station initialized", "0", "")
            genesis.hash = genesis.calculate_hash()
            self.chain.append(genesis)
            atomic_write_json(path, [asdict(b) for b in self.chain])

    def log(self, action: str, user: str, vm_name: str = None,
            template: str = None, detail: str = None) -> AuditBlock:
        with self.lock:
            prev = self.chain[-1]
            block = AuditBlock(len(self.chain), iso(utcnow()), action, user, vm_name,
                               template, detail, prev.hash, "")
            block.hash = block.calculate_hash()
            self.chain.append(block)
            atomic_write_json(self.path, [asdict(b) for b in self.chain])
        logger.info(f"AUDIT: {action} user={user} vm={vm_name} template={template} {detail or ''}")
        return block

    def verify(self) -> bool:
        with self.lock:
            for i, curr in enumerate(self.chain):
                if curr.hash != curr.calculate_hash():
                    return False
                if i and curr.previous_hash != self.chain[i - 1].hash:
                    return False
            return True

    def head(self) -> str:
        return self.chain[-1].hash

    def history(self, limit: int = 50) -> List[dict]:
        return [asdict(b) for b in self.chain[-limit:]]


# =============================================================================
# TART
# =============================================================================

def run_tart(cmd: List[str], timeout: int = 60) -> tuple:
    try:
        r = subprocess.run([TART] + cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode
    except subprocess.TimeoutExpired:
        return "", "timeout", 1
    except OSError as e:
        return "", str(e), 1


def list_vms() -> List[dict]:
    """Local VMs from `tart list` (OCI cache entries are skipped)."""
    stdout, _, rc = run_tart(["list", "--format", "json"])
    if rc != 0:
        return []
    try:
        rows = json.loads(stdout)
    except ValueError:
        return []
    return [{"name": r.get("Name"), "state": r.get("State", "unknown"),
             "source": r.get("Source")}
            for r in rows if r.get("Source") == "local"]


def managed(name: str) -> bool:
    return name.startswith(PREFIX)


# =============================================================================
# SESSIONS (persisted, so a restart doesn't strand VMs)
# =============================================================================

class Sessions:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        self.by_vm: Dict[str, dict] = {}
        self.procs: Dict[str, subprocess.Popen] = {}
        if os.path.exists(path):
            with open(path) as f:
                self.by_vm = json.load(f)

    def save(self):
        atomic_write_json(self.path, self.by_vm)

    def add(self, s: dict):
        with self.lock:
            self.by_vm[s["vm_name"]] = s
            self.save()

    def remove(self, vm_name: str):
        with self.lock:
            self.by_vm.pop(vm_name, None)
            self.procs.pop(vm_name, None)
            self.save()

    def count(self, os_name: Optional[str] = None) -> int:
        with self.lock:
            return sum(1 for s in self.by_vm.values() if os_name in (None, s["os"]))


class ZeroStation:
    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.log_dir = os.path.join(data_dir, "logs")
        os.makedirs(self.log_dir, exist_ok=True)
        self.audit = AuditChain(os.path.join(data_dir, "audit_chain.json"))
        self.sessions = Sessions(os.path.join(data_dir, "sessions.json"))
        self.create_lock = threading.Lock()

    # -- create ---------------------------------------------------------------
    def create(self, template: str, user: str, name: Optional[str] = None,
               ttl_minutes: Optional[int] = None) -> dict:
        cfg = VM_TEMPLATES.get(template)
        if not cfg:
            raise ValueError(f"unknown template: {template}")
        if name is not None and not NAME_RE.match(name):
            raise ValueError("name must be lowercase letters, digits and dashes (max 40)")
        ttl = DEFAULT_TTL_MIN if ttl_minutes is None else ttl_minutes
        if not 1 <= ttl <= MAX_TTL_MIN:
            raise ValueError(f"ttl_minutes must be 1..{MAX_TTL_MIN}")
        vm_name = PREFIX + (name or f"{template}-{uuid.uuid4().hex[:8]}")

        with self.create_lock:  # capacity checks + reservation are atomic
            if self.sessions.count() >= MAX_VMS:
                raise LimitError(f"max {MAX_VMS} concurrent VMs")
            if cfg["os"] == "macos" and self.macos_running() >= MACOS_GUEST_LIMIT:
                raise LimitError("macOS allows at most 2 concurrent macOS VMs per host")
            if vm_name in self.sessions.by_vm or any(v["name"] == vm_name for v in list_vms()):
                raise ConflictError(f"VM {vm_name} already exists")
            now = utcnow()
            session = {
                "session_id": uuid.uuid4().hex, "vm_name": vm_name, "template": template,
                "os": cfg["os"], "user": user, "memory_mb": cfg["memory"], "cpu": cfg["cpu"],
                "network": cfg["network"], "started": iso(now),
                "expires": iso(now + timedelta(minutes=ttl)), "state": "creating",
            }
            self.sessions.add(session)

        try:
            self._provision(vm_name, cfg)
        except Exception as e:
            run_tart(["delete", vm_name])
            self.sessions.remove(vm_name)
            self.audit.log("FAIL", user, vm_name, template, str(e)[:300])
            raise TartError(str(e)) from e

        with self.sessions.lock:
            session["state"] = "running"
            self.sessions.save()
        self.audit.log("CREATE", user, vm_name, template,
                       f"ttl={ttl}m net={cfg['network']} mem={cfg['memory']}MB cpu={cfg['cpu']}")
        return dict(session)

    def _provision(self, vm_name: str, cfg: dict):
        _, err, rc = run_tart(["clone", cfg["image"], vm_name], timeout=1800)
        if rc:
            raise RuntimeError(f"clone failed: {err.strip()}")
        _, err, rc = run_tart(["set", vm_name, "--memory", str(cfg["memory"]),
                               "--cpu", str(cfg["cpu"])])
        if rc:
            raise RuntimeError(f"set failed: {err.strip()}")
        cmd = [TART, "run", vm_name, "--no-graphics"]
        if cfg["network"] == "softnet":
            cmd.append("--net-softnet")
            if cfg.get("allow"):
                cmd.append("--net-softnet-allow=" + ",".join(cfg["allow"]))
        log = open(os.path.join(self.log_dir, f"{vm_name}.log"), "ab")
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True)
        log.close()
        self.sessions.procs[vm_name] = proc
        time.sleep(2)
        if proc.poll() is not None:
            tail = self.log_tail(vm_name)
            if "root privileges" in tail:
                tail = ("Softnet needs root. One-time setup: "
                        "sudo chown root:wheel \"$(realpath \"$(which softnet)\")\" && "
                        "sudo chmod u+s \"$(realpath \"$(which softnet)\")\"  "
                        "(see github.com/cirruslabs/softnet)")
            raise RuntimeError(f"tart run exited ({proc.returncode}): {tail}")

    def macos_running(self) -> int:
        """macOS guests count against Apple's limit even if we didn't start them."""
        ours = self.sessions.count("macos")
        theirs = 0
        for vm in list_vms():
            if vm["state"] == "running" and not managed(vm["name"]):
                out, _, rc = run_tart(["get", vm["name"], "--format", "json"])
                try:
                    if rc == 0 and json.loads(out).get("OS") == "darwin":
                        theirs += 1
                except ValueError:
                    pass
        return ours + theirs

    # -- destroy --------------------------------------------------------------
    def destroy(self, vm_name: str, user: str, action: str = "DESTROY") -> dict:
        if not managed(vm_name):
            raise PermissionError(f"{vm_name} was not created by Zero Station; refusing")
        known = vm_name in self.sessions.by_vm
        exists = any(v["name"] == vm_name for v in list_vms())
        if not known and not exists:
            raise KeyError(vm_name)
        run_tart(["stop", vm_name, "--timeout", "10"], timeout=40)
        proc = self.sessions.procs.get(vm_name)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        _, err, rc = run_tart(["delete", vm_name])
        self.sessions.remove(vm_name)
        self.audit.log(action, user, vm_name, detail="deleted" if rc == 0 else f"delete: {err.strip()}")
        return {"vm_name": vm_name, "status": "destroyed" if rc == 0 else "delete-failed"}

    # -- housekeeping ---------------------------------------------------------
    def reap_expired(self):
        now = utcnow()
        with self.sessions.lock:
            expired = [n for n, s in self.sessions.by_vm.items()
                       if s["state"] == "running" and datetime.fromisoformat(s["expires"]) <= now]
        for n in expired:
            try:
                self.destroy(n, "SYSTEM", action="EXPIRE")
            except Exception as e:
                logger.error(f"reap {n}: {e}")

    def reconcile(self):
        """At startup, nothing from a previous run survives.

        The server owns no running `tart run` process yet, so any zs- VM is
        either stopped (host rebooted) or running detached from a crashed
        server. Both are destroyed; sessions whose VM is already gone are
        dropped. Non-zs- VMs are never touched.
        """
        local = {v["name"] for v in list_vms()}
        for n in list(self.sessions.by_vm):
            if n not in local:
                self.sessions.remove(n)
        for n in sorted(local):
            if managed(n):
                self.destroy(n, "SYSTEM", action="ORPHAN")

    def ip(self, vm_name: str, wait: int = 0) -> Optional[str]:
        out, _, rc = run_tart(["ip", vm_name, "--wait", str(wait)], timeout=wait + 15)
        out = out.strip()
        try:
            ipaddress.ip_address(out)
            return out
        except ValueError:
            return None

    def log_tail(self, vm_name: str, n: int = 400) -> str:
        try:
            with open(os.path.join(self.log_dir, f"{vm_name}.log"), "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - n))
                return f.read().decode(errors="replace").strip()
        except OSError:
            return ""


class LimitError(Exception):
    pass


class ConflictError(Exception):
    pass


class TartError(Exception):
    pass


# =============================================================================
# HTTP API
# =============================================================================

def build_app(zs: ZeroStation):
    from fastapi import Depends, FastAPI, Header, HTTPException
    from fastapi.responses import HTMLResponse
    from pydantic import BaseModel

    def auth(authorization: Optional[str] = Header(None), token: Optional[str] = None):
        # Header for API clients; ?token= so the dashboard opens in a browser.
        if TOKEN and not (hmac.compare_digest(authorization or "", f"Bearer {TOKEN}")
                          or hmac.compare_digest(token or "", TOKEN)):
            raise HTTPException(401, "missing or wrong token (Authorization: Bearer $ZS_TOKEN)")

    app = FastAPI(title="Zero Station", version=__version__)
    api = [Depends(auth)]

    class CreateVM(BaseModel):
        name: Optional[str] = None
        template: str = "default"
        user: str = "local"
        ttl_minutes: Optional[int] = None

    class VMAction(BaseModel):
        user: str = "local"

    def with_access(s: dict) -> dict:
        s = dict(s)
        ip = zs.ip(s["vm_name"])
        s["ip"] = ip
        if ip:
            s["ssh"] = f"ssh {SSH_USER.get(s['os'], 'admin')}@{ip}"
            if s["os"] == "macos":
                s["vnc"] = f"vnc://{ip}"
        return s

    # Plain `def` endpoints run in FastAPI's threadpool, so a slow clone
    # doesn't freeze every other request.

    @app.get("/health")
    def health():
        return {"status": "OK", "service": "zero-station", "version": __version__,
                "active": zs.sessions.count(), "max": MAX_VMS,
                "audit_blocks": len(zs.audit.chain), "audit_valid": zs.audit.verify(),
                "timestamp": iso(utcnow())}

    @app.get("/templates", dependencies=api)
    def templates():
        return {"templates": VM_TEMPLATES}

    @app.get("/vms", dependencies=api)
    def vms():
        return {"vms": [with_access(s) for s in zs.sessions.by_vm.values()]}

    @app.get("/vm/{vm_name}", dependencies=api)
    def vm(vm_name: str):
        s = zs.sessions.by_vm.get(vm_name)
        if not s:
            raise HTTPException(404, "not a Zero Station VM")
        return with_access(s)

    @app.post("/vm/create", dependencies=api)
    def create(req: CreateVM):
        try:
            s = zs.create(req.template, req.user, req.name, req.ttl_minutes)
        except ValueError as e:
            raise HTTPException(400, str(e))
        except LimitError as e:
            raise HTTPException(429, str(e))
        except ConflictError as e:
            raise HTTPException(409, str(e))
        except TartError as e:
            raise HTTPException(500, str(e))
        s["ip"] = zs.ip(s["vm_name"], wait=60)
        if s["ip"]:
            s["ssh"] = f"ssh {SSH_USER.get(s['os'], 'admin')}@{s['ip']}"
        return s

    @app.post("/vm/{vm_name}/destroy", dependencies=api)
    @app.post("/vm/{vm_name}/stop", dependencies=api)  # v1.0 name, kept for compatibility
    def destroy(vm_name: str, req: Optional[VMAction] = None):
        try:
            return zs.destroy(vm_name, req.user if req else "local")
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except KeyError:
            raise HTTPException(404, "VM not found")

    @app.get("/audit", dependencies=api)
    def audit(limit: int = 50):
        return {"chain_length": len(zs.audit.chain), "valid": zs.audit.verify(),
                "head": zs.audit.head(), "blocks": zs.audit.history(limit)}

    @app.get("/", response_class=HTMLResponse, dependencies=api)
    def index():
        e = html.escape
        tpl = "".join(
            f'<div class="t"><b>{e(k)}</b> — {e(v["description"])} '
            f'({v["memory"] // 1024}G RAM, {v["cpu"]} CPU, {e(v["os"])}, {e(v["network"])})</div>'
            for k, v in VM_TEMPLATES.items())
        rows = "".join(
            f'<div class="s"><b>{e(s["vm_name"])}</b> — {e(s["template"])} — {e(s["user"])} '
            f'— expires {e(s["expires"])}</div>' for s in zs.sessions.by_vm.values()
        ) or '<div class="s dim">No VMs running</div>'
        return f"""<html><head><title>Zero Station</title>
<style>body{{background:#0a0a0a;color:#e0e0e0;font-family:monospace;padding:20px;max-width:900px;margin:0 auto}}
.t,.s{{background:#141414;padding:10px;margin:4px 0;border-radius:4px}}
.t{{border-left:3px solid #ffd400}} .s{{border-left:3px solid #3b8eea}} .dim{{color:#666}}
h2{{color:#ffd400}}</style></head><body>
<h1 style="color:#3b8eea">ZERO STATION <small>v{__version__}</small></h1>
<p>Ephemeral VM orchestrator for Apple Silicon — {zs.sessions.count()}/{MAX_VMS} VMs</p>
<h2>Running</h2>{rows}<h2>Templates</h2>{tpl}</body></html>"""

    return app


def reaper(zs: ZeroStation, stop: threading.Event):
    while not stop.wait(REAP_INTERVAL):
        zs.reap_expired()


def serve():
    import uvicorn
    loopback = HOST in ("127.0.0.1", "::1", "localhost")
    if not loopback and not TOKEN:
        sys.exit("Refusing to listen on a non-loopback address without ZS_TOKEN set.")
    if not os.path.exists(TART):
        sys.exit(f"Tart not found at {TART} (brew install cirruslabs/cli/tart)")
    os.makedirs(DATA_DIR, exist_ok=True)
    zs = ZeroStation(DATA_DIR)
    zs.reconcile()
    stop = threading.Event()
    threading.Thread(target=reaper, args=(zs, stop), daemon=True).start()
    print(f"Zero Station v{__version__} on http://{HOST}:{PORT}"
          + ("" if TOKEN else "  (no token: loopback only)"))
    try:
        uvicorn.run(build_app(zs), host=HOST, port=PORT, log_level="info")
    finally:
        stop.set()


# =============================================================================
# CLI CLIENT
# =============================================================================

def _call(method: str, path: str, body: Optional[dict] = None):
    import urllib.error
    import urllib.request
    url = os.environ.get("ZS_URL", f"http://127.0.0.1:{PORT}") + path
    req = urllib.request.Request(url, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    if TOKEN:
        req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=1900) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            detail = json.load(e).get("detail")
        except ValueError:
            detail = e.reason
        sys.exit(f"error {e.code}: {detail}")
    except urllib.error.URLError as e:
        sys.exit(f"can't reach Zero Station at {url}: {e.reason} (is `zs serve` running?)")


USAGE = """Zero Station v{v}

  zs serve                          start the server (127.0.0.1:{port})
  zs create [template] [--name N] [--ttl MIN]
  zs ls                             running VMs, IPs, expiry
  zs ssh <vm>                       ssh into a VM
  zs rm <vm>                        destroy a VM now
  zs templates
  zs audit [--verify]

Env: ZS_URL, ZS_TOKEN, ZS_HOST, ZS_PORT, ZS_DATA_DIR (see README)"""


def main(argv: Optional[List[str]] = None):
    argv = sys.argv[1:] if argv is None else argv
    cmd = argv[0] if argv else "serve"
    args = argv[1:]

    def opt(flag):
        if flag in args:
            i = args.index(flag)
            val = args[i + 1] if i + 1 < len(args) else None
            del args[i:i + 2]
            return val
        return None

    if cmd in ("-h", "--help", "help"):
        print(USAGE.format(v=__version__, port=PORT))
    elif cmd in ("-V", "--version", "version"):
        print(__version__)
    elif cmd == "serve":
        serve()
    elif cmd == "create":
        name, ttl = opt("--name"), opt("--ttl")
        body = {"template": args[0] if args else "default",
                "user": os.environ.get("USER", "local"), "name": name,
                "ttl_minutes": int(ttl) if ttl else None}
        print(f"creating {body['template']} (first run downloads the image; can take a while)...")
        s = _call("POST", "/vm/create", body)
        print(f"{s['vm_name']}  ip={s.get('ip') or '?'}  expires={s['expires']}")
        if s.get("ssh"):
            print(f"  {s['ssh']}   (password: admin)")
    elif cmd == "ls":
        for s in _call("GET", "/vms")["vms"]:
            print(f"{s['vm_name']:<28} {s['template']:<12} {s.get('ip') or '-':<16} expires {s['expires']}")
    elif cmd == "ssh" and args:
        s = _call("GET", f"/vm/{args[0]}")
        if not s.get("ip"):
            sys.exit("no IP yet — still booting?")
        os.execvp("ssh", ["ssh", "-o", "StrictHostKeyChecking=no",
                          "-o", "UserKnownHostsFile=/dev/null",
                          f"{SSH_USER.get(s['os'], 'admin')}@{s['ip']}"] + args[1:])
    elif cmd == "rm" and args:
        print(_call("POST", f"/vm/{args[0]}/destroy", {"user": os.environ.get("USER", "local")})["status"])
    elif cmd == "templates":
        for k, v in _call("GET", "/templates")["templates"].items():
            print(f"{k:<12} {v['os']:<6} {v['memory'] // 1024:>3}G {v['cpu']:>2}cpu  {v['network']:<8} {v['description']}")
    elif cmd == "audit":
        a = _call("GET", "/audit")
        if "--verify" not in args:
            for b in a["blocks"]:
                print(f"{b['index']:>4} {b['timestamp']} {b['action']:<8} {b['user']:<10} {b['vm_name'] or ''}")
        print(f"chain {a['chain_length']} blocks, valid={a['valid']}, head={a['head'][:16]}")
    else:
        sys.exit(USAGE.format(v=__version__, port=PORT))


if __name__ == "__main__":
    main()
