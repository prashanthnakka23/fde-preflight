"""Environment checks.

Each check returns a Result. A check never raises: a check that blows up is
itself a finding, because in a customer environment the thing that crashes your
probe is usually the thing that will crash your deployment.

Every failure carries a `fix` and an `owner`. The owner field is the point of
this whole tool. "Egress to the model API is blocked" is not actionable; "Egress
to api.anthropic.com:443 is blocked, customer network team must allowlist it,
here is the CIDR" is a line item someone can be assigned in a status meeting.
"""

from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable

CUSTOMER = "customer"   # their IT, their network, their cloud account
US = "us"               # our deployment, our container, our code
EITHER = "either"

PASS, WARN, FAIL = "pass", "warn", "fail"


@dataclass
class Result:
    name: str
    status: str
    detail: str
    fix: str = ""
    owner: str = EITHER
    blocking: bool = True


@dataclass
class Check:
    key: str
    name: str
    fn: Callable
    blocking: bool = True
    tags: list = field(default_factory=list)


# --------------------------------------------------------------------------
# egress
# --------------------------------------------------------------------------

def check_egress(cfg) -> list:
    """Reach the endpoints the app cannot run without.

    Three failure modes get conflated in the field and they need different
    people to fix them, so they are reported separately:
      - DNS does not resolve        -> split-horizon DNS, needs their DNS team
      - TCP connect refused/timeout -> firewall or proxy, needs their network team
      - TLS handshake fails         -> TLS interception, needs their PKI team
    """
    out = []
    for ep in cfg.get("egress", []):
        host = ep["host"]
        port = int(ep.get("port", 443))
        label = f"egress {host}:{port}"

        try:
            socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            out.append(Result(
                label, FAIL, f"DNS does not resolve ({exc.strerror or exc})",
                fix=f"Confirm {host} resolves from inside this subnet. Split-horizon "
                    f"DNS or a missing forwarder is the usual cause.",
                owner=CUSTOMER))
            continue

        try:
            with socket.create_connection((host, port), timeout=6) as sock:
                if port == 443:
                    ctx = ssl.create_default_context()
                    try:
                        with ctx.wrap_socket(sock, server_hostname=host) as tls:
                            issuer = dict(x[0] for x in tls.getpeercert()["issuer"])
                            org = issuer.get("organizationName", "unknown")
                        out.append(Result(label, PASS, f"reachable, TLS issuer {org}"))
                    except ssl.SSLCertVerificationError as exc:
                        out.append(Result(
                            label, FAIL, f"TLS verification failed: {exc.verify_message}",
                            fix="A TLS-intercepting proxy is re-signing this connection. "
                                "Either get the corporate CA bundle mounted into the "
                                "container, or get this host added to the proxy bypass list. "
                                "Do not disable verification.",
                            owner=CUSTOMER))
                else:
                    out.append(Result(label, PASS, "reachable"))
        except (socket.timeout, TimeoutError):
            out.append(Result(
                label, FAIL, "TCP connect timed out",
                fix=f"Firewall is dropping outbound {port}/tcp to {host}. Ask for an "
                    f"egress rule. A drop rather than a reject usually means a cloud "
                    f"firewall, not a host one.",
                owner=CUSTOMER))
        except ConnectionRefusedError:
            out.append(Result(
                label, FAIL, "connection refused",
                fix=f"Something answered and said no. Check whether egress is forced "
                    f"through a proxy; if so set HTTPS_PROXY and re-run.",
                owner=CUSTOMER))
        except OSError as exc:
            out.append(Result(label, FAIL, f"connect failed: {exc}",
                              fix="Capture this error verbatim for the network team.",
                              owner=CUSTOMER))
    return out


# --------------------------------------------------------------------------
# secrets
# --------------------------------------------------------------------------

def check_secrets(cfg) -> list:
    """Presence and shape only. Values are never read into the report.

    A secret that exists but is empty is the single most common cause of a
    deployment that comes up healthy and then fails on first real request.
    """
    out = []
    for s in cfg.get("secrets", []):
        var = s["env"]
        val = os.environ.get(var)
        if val is None:
            out.append(Result(
                f"secret {var}", FAIL, "not set",
                fix=s.get("fix", f"Inject {var} from the secret store before start. "
                                 f"Confirm the workload identity can read it."),
                owner=CUSTOMER))
        elif not val.strip():
            out.append(Result(
                f"secret {var}", FAIL, "set but empty",
                fix="The secret reference resolved to an empty string. Usually a wrong "
                    "key name or a secret version that was never populated.",
                owner=CUSTOMER))
        elif "min_len" in s and len(val) < int(s["min_len"]):
            out.append(Result(
                f"secret {var}", WARN, f"shorter than expected ({len(val)} chars)",
                fix="Looks truncated. Check for a copy-paste that dropped characters, "
                    "or a trailing newline stripped by the injector.",
                owner=CUSTOMER, blocking=False))
        else:
            out.append(Result(f"secret {var}", PASS, f"present, {len(val)} chars"))
    return out


# --------------------------------------------------------------------------
# compute
# --------------------------------------------------------------------------

def _mem_total_gb():
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) / 1024 / 1024
    except OSError:
        pass
    return None


def check_compute(cfg) -> list:
    out = []
    want = cfg.get("compute", {})

    if "min_memory_gb" in want:
        have = _mem_total_gb()
        need = float(want["min_memory_gb"])
        if have is None:
            out.append(Result("memory", WARN, "could not read /proc/meminfo",
                              fix="Non-Linux host or restricted procfs. Confirm by hand.",
                              owner=US, blocking=False))
        elif have < need:
            out.append(Result(
                "memory", FAIL, f"{have:.1f} GB available, {need:.1f} GB required",
                fix=f"Resize the instance or raise the container memory limit to at "
                    f"least {need:.1f} GB. A limit below the working set shows up as "
                    f"OOMKilled under load, not at startup.",
                owner=CUSTOMER))
        else:
            out.append(Result("memory", PASS, f"{have:.1f} GB"))

    if "min_disk_gb" in want:
        path = want.get("disk_path", "/")
        need = float(want["min_disk_gb"])
        try:
            free = shutil.disk_usage(path).free / 1024 ** 3
            if free < need:
                out.append(Result(
                    "disk", FAIL, f"{free:.1f} GB free on {path}, {need:.1f} GB required",
                    fix=f"Expand the volume at {path} or point the model and embedding "
                        f"cache at a larger mount.",
                    owner=CUSTOMER))
            else:
                out.append(Result("disk", PASS, f"{free:.1f} GB free on {path}"))
        except OSError as exc:
            out.append(Result("disk", FAIL, f"cannot stat {path}: {exc}",
                              fix=f"Confirm {path} is mounted inside the container.",
                              owner=US))

    for binary in want.get("requires_binaries", []):
        if shutil.which(binary):
            out.append(Result(f"binary {binary}", PASS, shutil.which(binary)))
        else:
            out.append(Result(
                f"binary {binary}", FAIL, "not on PATH",
                fix=f"{binary} is missing from the runtime image. Add it to the "
                    f"Dockerfile rather than installing it on the host.",
                owner=US))

    if want.get("gpu"):
        out.append(_check_gpu())

    return out


def _check_gpu() -> Result:
    if not shutil.which("nvidia-smi"):
        return Result(
            "gpu", FAIL, "nvidia-smi not found",
            fix="Either the node has no GPU, or the container was started without the "
                "NVIDIA runtime. Check `docker run --gpus all` / the k8s device plugin "
                "before assuming the hardware is absent.",
            owner=EITHER)
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,driver_version,memory.total",
             "--format=csv,noheader"],
            capture_output=True, text=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return Result("gpu", FAIL, f"nvidia-smi failed: {exc}",
                      fix="Driver or device file problem on the node.", owner=CUSTOMER)
    if out.returncode != 0:
        return Result("gpu", FAIL, (out.stderr or "nvidia-smi returned nonzero").strip(),
                      fix="Driver/container-runtime mismatch on the node.", owner=CUSTOMER)
    first = out.stdout.strip().splitlines()[0] if out.stdout.strip() else "unknown"
    return Result("gpu", PASS, first)


# --------------------------------------------------------------------------
# datastore
# --------------------------------------------------------------------------

def check_datastore(cfg) -> list:
    """Reachability and required extensions, without a driver dependency.

    Deliberately a TCP check plus an optional psql probe. A preflight tool that
    needs psycopg2 installed before it can tell you anything is a preflight tool
    you cannot run on day one.
    """
    db = cfg.get("datastore")
    if not db:
        return []

    host, port = db["host"], int(db.get("port", 5432))
    out = []
    try:
        with socket.create_connection((host, port), timeout=6):
            out.append(Result(f"datastore {host}:{port}", PASS, "reachable"))
    except OSError as exc:
        out.append(Result(
            f"datastore {host}:{port}", FAIL, f"unreachable: {exc}",
            fix="Check the VPC peering or private-service-connect path, and whether the "
                "database firewall allows this subnet. From a private subnet this is "
                "almost always the missing authorized network.",
            owner=CUSTOMER))
        return out

    for ext in db.get("requires_extensions", []):
        if not shutil.which("psql"):
            out.append(Result(
                f"extension {ext}", WARN, "psql not available, not verified",
                fix=f"Run: SELECT 1 FROM pg_extension WHERE extname = '{ext}';",
                owner=US, blocking=False))
            continue
        q = f"SELECT 1 FROM pg_extension WHERE extname = '{ext}'"
        res = subprocess.run(["psql", "-tAqc", q], capture_output=True, text=True,
                             timeout=15)
        if res.returncode != 0:
            out.append(Result(f"extension {ext}", WARN,
                              f"query failed: {res.stderr.strip()[:120]}",
                              fix="Check PGHOST/PGUSER/PGPASSWORD for the probe.",
                              owner=US, blocking=False))
        elif res.stdout.strip() == "1":
            out.append(Result(f"extension {ext}", PASS, "installed"))
        else:
            out.append(Result(
                f"extension {ext}", FAIL, "not installed",
                fix=f"CREATE EXTENSION {ext}; requires superuser or the rds_superuser "
                    f"role. On managed Postgres confirm {ext} is on the provider's "
                    f"allowed-extensions list before promising a date.",
                owner=CUSTOMER))
    return out


# --------------------------------------------------------------------------
# clock
# --------------------------------------------------------------------------

def check_clock(cfg) -> list:
    """Drift against an HTTPS Date header.

    Worth its own check because the symptom is a signature or token validation
    error three layers away from the clock, and nobody looks at the clock first.
    """
    ref = cfg.get("clock", {}).get("reference")
    if not ref:
        return []
    try:
        import urllib.error
        import urllib.request
        from email.utils import parsedate_to_datetime
        t0 = time.time()
        try:
            headers = urllib.request.urlopen(ref, timeout=8).headers
        except urllib.error.HTTPError as http_err:
            headers = http_err.headers      # a 401 or 404 still carries Date
        server = parsedate_to_datetime(headers["Date"]).timestamp()
        skew = abs(server - (t0 + time.time()) / 2)
    except Exception as exc:                      # noqa: BLE001 - any failure is a finding
        return [Result("clock", WARN, f"could not sample reference time: {exc}",
                       fix="Check by hand if auth errors appear.",
                       owner=EITHER, blocking=False)]
    if skew > 120:
        return [Result(
            "clock", FAIL, f"{skew:.0f}s drift from {ref}",
            fix="NTP is not running or is blocked. Expect OAuth and signed-request "
                "failures that look like credential problems. Fix the clock first.",
            owner=CUSTOMER)]
    if skew > 30:
        return [Result("clock", WARN, f"{skew:.0f}s drift", fix="Watch for token expiry "
                       "edge cases.", owner=CUSTOMER, blocking=False)]
    return [Result("clock", PASS, f"{skew:.0f}s drift")]


REGISTRY = [
    Check("egress", "Outbound connectivity", check_egress, tags=["network"]),
    Check("secrets", "Secret availability", check_secrets, tags=["identity"]),
    Check("compute", "Compute and runtime", check_compute, tags=["capacity"]),
    Check("datastore", "Datastore", check_datastore, tags=["data"]),
    Check("clock", "Clock skew", check_clock, blocking=False, tags=["identity"]),
]
