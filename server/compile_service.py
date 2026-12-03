#!/usr/bin/env python3
"""compile_service.py — compile-as-a-service for the Singularity LKM.

Build an installable .ko for a foreign kernel without touching the target's
toolchain. The client sends kernel identity; the service returns a built,
stripped, checksummed module plus a signature/vermagic report.

Endpoints (all POST, X-Token auth):
  /info                      -> service capabilities + cached kernels
  /build                     -> {"kernel":..., "config":{...}} => {"job":id}
  /job/<id>                  -> poll => {state, log_tail, sha256, size, url}
  /ko/<id>                   -> download the .ko (application/octet-stream)
  /cache                     -> list cached kernels

Kernel headers:
  * headers for the requested version present locally  -> build directly
  * otherwise the client must upload them first (POST /headers/:kver)

Everything is stdlib-only; builds run in a scratch copy of the source tree so
a failed compile cannot poison the shared checkout.

Env:
  CS_TOKEN    shared secret for X-Token (empty = no auth)
  CS_REPO     path to the singularity source tree
  CS_WORK     scratch root (default ./cs_work)
  CS_PORT     listen port (default 8099)
  CS_BIND     bind address (default 0.0.0.0)
"""
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get("CS_REPO", os.path.abspath(os.path.join(ROOT, "..")))
WORK = os.environ.get("CS_WORK", os.path.join(ROOT, "cs_work"))
TOKEN = os.environ.get("CS_TOKEN", "")
PORT = int(os.environ.get("CS_PORT", "8099"))
BIND = os.environ.get("CS_BIND", "0.0.0.0")

HDR_ROOT = os.path.join(WORK, "headers")
JOB_ROOT = os.path.join(WORK, "jobs")
KO_ROOT = os.path.join(WORK, "ko")

_jobs = {}
_lock = threading.Lock()

SAFE = re.compile(r"[^A-Za-z0-9._+-]")


def safe(name):
    return SAFE.sub("_", name)[:64]


def kdir(kver):
    return os.path.join(HDR_ROOT, safe(kver))


def headers_ready(kver):
    """A usable build tree needs include/ plus the generated dirs."""
    b = os.path.join(kdir(kver), "build")
    return (os.path.isdir(os.path.join(b, "include")) and
            os.path.isfile(os.path.join(b, "Makefile")))


def log_op(event, extra):
    line = json.dumps({"t": int(time.time()), "ev": event, **extra})
    with open(os.path.join(WORK, "ops.log"), "a") as f:
        f.write(line + "\n")


class Job:
    def __init__(self, jid, kver, cfg):
        self.id = jid
        self.kver = kver
        self.cfg = cfg
        self.state = "queued"
        self.log = ""
        self.sha = None
        self.size = 0
        self.started = time.time()
        self.error = None

    def as_dict(self):
        return {
            "job": self.id, "state": self.state, "kernel": self.kver,
            "sha256": self.sha, "size": self.size, "error": self.error,
            "log_tail": self.log[-2000:],
            "url": f"/ko/{self.id}" if self.state == "done" else None,
        }


def run_build(job):
    job.state = "building"
    src = os.path.join(WORK, "src", job.id)
    ko_dir = os.path.join(KO_ROOT, job.id)
    try:
        shutil.copytree(REPO, src,
                        ignore=shutil.ignore_patterns(
                            ".git", "dist", "release", "cs_work",
                            "obfuscator", "server", "test"))
        cfg_path = os.path.join(src, "config.mk")
        with open(cfg_path, "a") as f:
            for k, v in job.cfg.items():
                if re.fullmatch(r"[A-Z0-9_]+", k):
                    f.write(f"{k} ?= {v}\n")

        kdir_ = kdir(job.kver)
        cmd = ["make", "-C", src, "release",
               f"TARGET_KVER={job.kver}",
               f"KDIR={os.path.join(kdir_, 'build')}",
               "RELEASE_ALLOW_DEFAULT=1"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        job.log += p.stdout[-4000:] + p.stderr[-4000:]

        built = os.path.join(src, f"{job.cfg.get('MODULE_NAME', 'net_core_helper')}.ko")
        if p.returncode != 0 or not os.path.isfile(built):
            job.state, job.error = "failed", "compile error"
            return

        os.makedirs(ko_dir, exist_ok=True)
        dst = os.path.join(ko_dir, "module.ko")
        shutil.copy(built, dst)
        blob = open(dst, "rb").read()
        job.sha = hashlib.sha256(blob).hexdigest()
        job.size = len(blob)
        job.state = "done"
        log_op("build_ok", {"kernel": job.kver, "sha": job.sha,
                            "size": job.size, "job": job.id})
    except subprocess.TimeoutExpired:
        job.state, job.error = "failed", "timeout"
    except Exception as e:                                # noqa: BLE001
        job.state, job.error = "failed", str(e)[:300]
    finally:
        shutil.rmtree(src, ignore_errors=True)


def vermagic_of(kver):
    b = os.path.join(kdir(kver), "build")
    try:
        out = subprocess.run(
            ["grep", "-h", "utsrelease", os.path.join(b, "include/generated/utsrelease.h")],
            capture_output=True, text=True).stdout
        m = re.search(r'"([^"]+)"', out)
        return m.group(1) if m else None
    except Exception:                                     # noqa: BLE001
        return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _auth(self):
        if not TOKEN:
            return True
        return hmac.compare_digest(self.headers.get("X-Token", ""), TOKEN)

    def _send(self, code, body, ctype="application/json", extra=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(n) if n else b""

    def log_message(self, *a):
        pass

    # ---- routes --------------------------------------------------------
    def do_GET(self):
        if not self._auth():
            return self._send(403, {"err": "bad token"})
        p = self.path

        if p == "/info":
            return self._send(200, {
                "service": "singularity-compile",
                "cached": sorted(os.listdir(HDR_ROOT)) if os.path.isdir(HDR_ROOT) else [],
                "jobs": len(_jobs),
            })

        if p == "/cache":
            out = []
            if os.path.isdir(HDR_ROOT):
                for k in sorted(os.listdir(HDR_ROOT)):
                    out.append({"kernel": k, "ready": headers_ready(k),
                                "vermagic": vermagic_of(k)})
            return self._send(200, {"kernels": out})

        if p.startswith("/job/"):
            j = _jobs.get(p.split("/", 2)[2])
            if not j:
                return self._send(404, {"err": "no such job"})
            return self._send(200, j.as_dict())

        if p.startswith("/ko/"):
            jid = p.split("/", 2)[2]
            f = os.path.join(KO_ROOT, jid, "module.ko")
            if not os.path.isfile(f):
                return self._send(404, {"err": "not ready"})
            return self._send(200, open(f, "rb").read(),
                              "application/octet-stream",
                              {"X-SHA256": hashlib.sha256(open(f, "rb").read()).hexdigest()})

        return self._send(404, {"err": "nope"})

    def do_POST(self):
        if not self._auth():
            return self._send(403, {"err": "bad token"})
        p = self.path

        if p == "/build":
            try:
                req = json.loads(self._body() or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"err": "bad json"})
            kver = str(req.get("kernel", "")).strip()
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*", kver):
                return self._send(400, {"err": "bad kernel string"})
            if not headers_ready(kver):
                return self._send(409, {"err": "headers missing — POST /headers/<kver>"})

            cfg = {k: str(v) for k, v in (req.get("config") or {}).items()}
            jid = secrets.token_hex(8)
            job = Job(jid, kver, cfg)
            with _lock:
                _jobs[jid] = job
            threading.Thread(target=run_build, args=(job,), daemon=True).start()
            log_op("build_start", {"kernel": kver, "job": jid, "cfg": cfg})
            return self._send(202, {"job": jid, "state": job.state})

        if p.startswith("/headers/"):
            kver = p.split("/", 2)[2]
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*", kver):
                return self._send(400, {"err": "bad kernel string"})
            body = self._body()
            if len(body) < 1024:
                return self._send(400, {"err": "empty upload"})
            d = kdir(kver)
            os.makedirs(d, exist_ok=True)
            try:
                with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as tf:
                    tf.extractall(d, filter="data")
            except Exception as e:                        # noqa: BLE001
                return self._send(400, {"err": f"bad tar: {e}"})
            if not headers_ready(kver):
                return self._send(422, {"err": "archive lacks build/include"})
            log_op("headers_ok", {"kernel": kver, "vermagic": vermagic_of(kver)})
            return self._send(200, {"ok": True, "kernel": kver,
                                    "vermagic": vermagic_of(kver)})

        return self._send(404, {"err": "nope"})


def main():
    for d in (WORK, HDR_ROOT, JOB_ROOT, KO_ROOT):
        os.makedirs(d, exist_ok=True)
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    print(f"compile-service on {BIND}:{PORT}  repo={REPO}  work={WORK}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
