"""Central configuration for Assay."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

VERSION = "1.3.0"
APP_NAME = "Assay"
APP_TAGLINE = "Automated Vulnerability Assessment Platform"

def _env(name: str, default=None):
    """Read ASSAY_* with AEGIS_* compatibility for existing deployments."""
    return os.environ.get(f"ASSAY_{name}", os.environ.get(f"AEGIS_{name}", default))


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(_env("DATA_DIR", BASE_DIR / "data")).resolve()
SCANS_DIR = DATA_DIR / "scans"
REPORTS_DIR = DATA_DIR / "reports"
ARTIFACTS_DIR = DATA_DIR / "artifacts"
DB_PATH = Path(_env("DB_PATH", DATA_DIR / "aegis.db"))
WORDLIST_DIR = DATA_DIR / "wordlists"

HOST = _env("HOST", "127.0.0.1")
PORT = int(_env("PORT", "8686"))
API_KEY = str(_env("API_KEY", "") or "").strip()

EXECUTOR_MODE = _env("EXECUTOR", "auto").lower()  # auto|docker|host
DOCKER_CONTAINER = _env("DOCKER_CONTAINER", "dsh-redteam-kali")
MAX_WORKERS = int(_env("WORKERS", "2"))

MAX_HOSTS = int(_env("MAX_HOSTS", "512"))
SCAN_TIMEOUT = int(_env("SCAN_TIMEOUT", "5400"))
TOOL_TIMEOUT = int(_env("TOOL_TIMEOUT", "900"))

DEFAULT_PORTS = "1-1000,3306,3389,5432,5900,6379,8000-8100,8443,9000,9200,27017"
DEFAULT_RATE = 150
DEFAULT_DIR_WORDLIST = "/usr/share/seclists/Discovery/Web-Content/common.txt"

# Chrome is used to render print-quality PDF reports.
_CHROME_CANDIDATES = [
    _env("CHROME", ""),
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    shutil.which("google-chrome") or "",
    shutil.which("chromium") or "",
]
CHROME_PATH = next((p for p in _CHROME_CANDIDATES if p and Path(p).exists()), "")

# Authorization gate. A scan cannot be created without explicit confirmation.
REQUIRE_AUTHORIZATION = _env("REQUIRE_AUTHZ", "1") != "0"

# Scheduled scans are disabled with ASSAY_SCHEDULER=0 (AEGIS_SCHEDULER also accepted) (tests, CI, one-shot use).
SCHEDULER_ENABLED = _env("SCHEDULER", "1").strip().lower() not in {
    "0", "false", "no", "off", ""}
INVENTORY_INBOX = _env("INVENTORY_INBOX","")
SCHEDULER_INTERVAL = max(5, int(_env("SCHEDULER_INTERVAL", "30")))
SCHEDULER_TICK_TIMEOUT = 5.0

# Fernet key for SSH credentials at rest (created 0600 on first use).
CREDENTIAL_KEY_PATH = Path(_env("CREDENTIAL_KEY_PATH", DATA_DIR / ".credential_key"))

# For local/lab scans, loopback targets are permitted. Set to 0 to refuse them.
ALLOW_LOCAL_TARGETS = _env("ALLOW_LOCAL", "0") != "0"

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_WEIGHT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

PHASES = [
    ("pre-engagement", "Pre-Engagement"),
    ("discovery", "Discovery"),
    ("enumeration", "Enumeration"),
    ("vulnerability-analysis", "Vulnerability Analysis"),
    ("verification-exploitation", "Exploits Suggesting"),
    ("reporting", "Reporting"),
]

PROFILES = {
    "quick": {
        "label": "Quick",
        "description": "Fast surface check: ports, tech fingerprint, safe nuclei templates.",
        "tools": ["nmap", "whatweb", "nuclei"],
    },
    "standard": {
        "label": "Standard",
        "description": "Safe full assessment: discovery, enumeration, CVE and web checks, ZAP. No exploitation.",
        "tools": ["nmap", "nmap_vuln", "subfinder", "whatweb", "ffuf",
                  "ssh_inventory", "nuclei", "nikto", "searchsploit", "zap"],
    },
    "deep": {
        "label": "Deep",
        "description": "Everything, including SQLi verification and credential checks. Intrusive — authorized targets only.",
        "tools": ["nmap", "nmap_vuln", "subfinder", "whatweb", "ffuf",
                  "amass", "dnsx", "naabu", "ssh_inventory", "nuclei", "nikto",
                  "searchsploit", "zap", "param_fuzz", "wapiti", "sqlmap", "hydra"],
    },
    "custom": {
        "label": "Custom",
        "description": "Pick exactly the tools you need.",
        "tools": [],
    },
}


def ensure_dirs() -> None:
    for path in (DATA_DIR, SCANS_DIR, REPORTS_DIR, ARTIFACTS_DIR, WORDLIST_DIR):
        path.mkdir(parents=True, exist_ok=True)


ALLOWED_HOSTS = frozenset(
    host.strip().lower() for host in
    _env("ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]").split(",") if host.strip()
)


def load_api_key() -> str:
    """Publish a complete key atomically, even with concurrent startups."""
    import secrets
    import tempfile

    if API_KEY:
        return API_KEY
    path = DATA_DIR / ".api_key"
    if not path.exists():
        with tempfile.NamedTemporaryFile(dir=DATA_DIR, delete=False) as tmp:
            tmp.write(secrets.token_urlsafe(32).encode())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            pass
        finally:
            os.unlink(tmp.name)
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise RuntimeError("Require a private .api_key file (chmod 600)")
    key = path.read_text().strip()
    if not key:
        raise RuntimeError("Empty API key file")
    return key
