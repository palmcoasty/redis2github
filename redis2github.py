#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# redis2github v1.0 - Sync Redis/Sentinel/Valkey IP-sets to GitHub for firewall blacklists
# Run 'redis2github' with no arguments to see the full command reference.

import subprocess, sys, os, importlib

def _bootstrap():
    """Install missing pip packages without restarting the process."""
    pkgs = [("redis", "redis>=4.0"), ("requests", "requests"), ("cryptography", "cryptography")]
    need = []
    for mod, pip_pkg in pkgs:
        try:
            __import__(mod)
        except ImportError:
            need.append(pip_pkg)
    if not need:
        return

    print(f"[bootstrap] Installing required packages: {', '.join(need)}", flush=True)
    pip_base = [sys.executable, "-m", "pip", "install", "--quiet"]

    # Try with --break-system-packages first (Ubuntu 23+ / Debian 12+), then without
    for extra in [["--break-system-packages"], []]:
        try:
            subprocess.check_call(
                pip_base + extra + need,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            break
        except subprocess.CalledProcessError:
            continue
    else:
        # Both attempts failed – give the user a manual fallback
        print(f"[bootstrap] Auto-install failed. Please run manually:")
        print(f"  pip3 install {' '.join(need)}")
        print(f"  -- or --")
        print(f"  pip3 install --break-system-packages {' '.join(need)}")
        sys.exit(1)

    # Invalidate Python's import caches so the newly installed packages are found
    importlib.invalidate_caches()

    # Verify every package is now importable
    still_missing = []
    for mod, _ in pkgs:
        try:
            __import__(mod)
        except ImportError:
            still_missing.append(mod)

    if still_missing:
        print(f"[bootstrap] Installed but not yet importable: {', '.join(still_missing)}")
        print(f"[bootstrap] Please run the command again.")
        sys.exit(0)

    print("[bootstrap] Packages installed successfully.", flush=True)

_bootstrap()

# ── Standard imports ───────────────────────────────────────────────────────────
import argparse, base64, hashlib, json, logging, re, signal, textwrap, threading, time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import redis as redis_lib
import redis.sentinel as redis_sentinel_lib
import requests
from cryptography.fernet import Fernet, InvalidToken

# ── Constants ──────────────────────────────────────────────────────────────────
VERSION       = "1.0.0"
APP           = "redis2github"

def _real_home() -> Path:
    """Return the home directory of the real (non-root) user.
    When the tool is invoked via sudo or runs as root in systemd, Path.home()
    returns /root instead of the actual user's home, so the Fernet key and
    config files cannot be found.  We fix that by checking SUDO_USER / USER."""
    if os.getuid() == 0:
        for env_var in ("SUDO_USER", "USER"):
            uname = os.environ.get(env_var)
            if uname and uname != "root":
                import pwd
                try:
                    return Path(pwd.getpwnam(uname).pw_dir)
                except KeyError:
                    pass
    return Path.home()

_HOME         = _real_home()
CONFIG_DIR    = _HOME / ".config" / APP
CONFIG_FILE   = CONFIG_DIR / "config.json"
KEY_FILE      = CONFIG_DIR / ".fernet.key"
LOG_FILE      = CONFIG_DIR / "redis2github.log"
PID_FILE      = CONFIG_DIR / "daemon.pid"
SYSTEMD_DIR   = _HOME / ".config" / "systemd" / "user"
SYSTEMD_SVC   = SYSTEMD_DIR / f"{APP}.service"

SUSPICIOUS_PATTERNS = [
    (r"/(wp-admin|administrator|phpmyadmin|adminer|cpanel|webadmin|manage|admin|panel)", "admin_panel"),
    (r"\.(php|php3|php4|php5|phtml|phar)(\?.*)?$",                                     "php_probe"),
    (r"/(\.env|\.git/?|\.htaccess|\.htpasswd|web\.config|config\.php|database\.php)",  "sensitive_file"),
    (r"(\.\./|%2e%2e%2f|\.\.\\\\|etc/passwd|/proc/self)",                              "path_traversal"),
    (r"/(xmlrpc\.php|wp-login\.php|wp-config\.php|setup\.php|install\.php|upgrade\.php)","cms_probe"),
    (r"/(shell|cmd\.php|eval|c99|r57|webshell|b374k|wso\.php|alfa\.php)",              "webshell"),
    (r"(union(\s|%20)+select|'--|;\s*drop\s+table|\bor\s+1\s*=\s*1\b)",               "sql_injection"),
    (r"(base64_decode\s*\(|eval\s*\(\s*base64)",                                        "code_injection"),
    (r"/(actuator|\.well-known/|\.DS_Store|thumbs\.db|/debug|/trace)",                 "info_disclosure"),
    (r"/(login|signin|auth|authenticate)(\?|$)",                                        "auth_probe"),
    (r"(\bpasswd\b|/etc/shadow|/etc/hosts)",                                            "lfi_probe"),
    (r"<script|javascript:|onerror=|onload=",                                           "xss_probe"),
]
COMPILED_PATTERNS = [(re.compile(p, re.IGNORECASE | re.DOTALL), name)
                     for p, name in SUSPICIOUS_PATTERNS]

DEFAULT_CONFIG: Dict[str, Any] = {
    "version": VERSION,
    "redis": {
        "mode": "direct",        # "direct" | "sentinel"
        "host": "127.0.0.1",
        "port": 6379,
        "password": None,        # None  = no auth
        "username": None,        # None  = no auth (Redis 6+ ACL)
        "db": 0,
        "sentinel": {
            "hosts": [["127.0.0.1", 26379]],
            "master_name": "mymaster",
            "sentinel_password": None,
            "redis_password": None,
            "redis_username": None,
        },
    },
    "github": {
        "token": None,           # Fernet-encrypted
        "repo":  None,           # "owner/repo"
    },
    "jobs": [],
    "analysis": {
        "enabled":         False,
        "reports_key":     "reports",
        "reports_format":  "json_list",  # json_list | hash | zset | list | string
        "blacklist_job_id": None,
        "threshold":       30,
        "interval":        300,          # seconds
        "last_run":        None,
    },
}

# ── Logging ────────────────────────────────────────────────────────────────────
def _setup_logging(verbose: bool = False):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    level = logging.DEBUG if verbose else logging.INFO
    fmt   = "%(asctime)s [%(levelname)s] %(message)s"
    logging.basicConfig(level=level, format=fmt,
                        handlers=[
                            logging.FileHandler(LOG_FILE),
                            logging.StreamHandler(sys.stdout),
                        ])

logger = logging.getLogger(APP)

# ══════════════════════════════════════════════════════════════════════════════
# Config manager
# ══════════════════════════════════════════════════════════════════════════════
class ConfigManager:
    def __init__(self):
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        self._fernet = self._load_or_create_key()

    # ── Encryption key (machine-local, 600 perms) ──────────────────────────
    def _load_or_create_key(self) -> Fernet:
        if KEY_FILE.exists():
            key = KEY_FILE.read_bytes()
        else:
            key = Fernet.generate_key()
            KEY_FILE.write_bytes(key)
            KEY_FILE.chmod(0o600)
        return Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except (InvalidToken, Exception):
            raise ValueError("Failed to decrypt stored secret – was the key file changed?")

    # ── Load / save ────────────────────────────────────────────────────────
    def load(self) -> Dict[str, Any]:
        if not CONFIG_FILE.exists():
            return json.loads(json.dumps(DEFAULT_CONFIG))
        with open(CONFIG_FILE) as f:
            data = json.load(f)
        # fill in missing keys from defaults
        for k, v in DEFAULT_CONFIG.items():
            if k not in data:
                data[k] = v
        return data

    def save(self, cfg: Dict[str, Any]):
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2))
        CONFIG_FILE.chmod(0o600)

    def get_github_token(self, cfg: Dict[str, Any]) -> Optional[str]:
        raw = cfg["github"].get("token")
        if not raw:
            return None
        return self.decrypt(raw)

    def set_github_token(self, cfg: Dict[str, Any], token: str):
        cfg["github"]["token"] = self.encrypt(token)

    def get_redis_password(self, cfg: Dict[str, Any], sentinel=False) -> Optional[str]:
        if sentinel:
            raw = cfg["redis"]["sentinel"].get("redis_password")
        else:
            raw = cfg["redis"].get("password")
        if not raw:
            return None
        return self.decrypt(raw)

    def set_redis_password(self, cfg: Dict[str, Any], password: str, sentinel=False):
        enc = self.encrypt(password)
        if sentinel:
            cfg["redis"]["sentinel"]["redis_password"] = enc
        else:
            cfg["redis"]["password"] = enc

    def get_sentinel_password(self, cfg: Dict[str, Any]) -> Optional[str]:
        raw = cfg["redis"]["sentinel"].get("sentinel_password")
        if not raw:
            return None
        return self.decrypt(raw)

    def set_sentinel_password(self, cfg: Dict[str, Any], password: str):
        cfg["redis"]["sentinel"]["sentinel_password"] = self.encrypt(password)

# ══════════════════════════════════════════════════════════════════════════════
# Redis / Valkey / Sentinel manager
# ══════════════════════════════════════════════════════════════════════════════
class RedisManager:
    def __init__(self, cfg: Dict[str, Any], conf_mgr: ConfigManager):
        self.cfg      = cfg
        self.conf_mgr = conf_mgr
        self._client: Optional[redis_lib.Redis] = None
        self._server_type: Optional[str] = None   # "redis" | "valkey"

    def _connect_direct(self) -> redis_lib.Redis:
        rc = self.cfg["redis"]
        password = self.conf_mgr.get_redis_password(self.cfg, sentinel=False)
        username = rc.get("username") or None
        kwargs = dict(
            host=rc["host"], port=rc["port"], db=rc.get("db", 0),
            decode_responses=True, socket_timeout=5, socket_connect_timeout=5,
        )
        if password:
            kwargs["password"] = password
        if username:
            kwargs["username"] = username
        return redis_lib.Redis(**kwargs)

    def _connect_sentinel(self) -> redis_lib.Redis:
        sc         = self.cfg["redis"]["sentinel"]
        s_password = self.conf_mgr.get_sentinel_password(self.cfg)
        r_password = self.conf_mgr.get_redis_password(self.cfg, sentinel=True)
        r_username = sc.get("redis_username") or None

        sentinel_kwargs: Dict[str, Any] = {"socket_timeout": 5}
        if s_password:
            sentinel_kwargs["password"] = s_password

        connection_kwargs: Dict[str, Any] = {"socket_timeout": 5, "decode_responses": True}
        if r_password:
            connection_kwargs["password"] = r_password
        if r_username:
            connection_kwargs["username"] = r_username

        hosts = [tuple(h) for h in sc["hosts"]]
        sentinel = redis_sentinel_lib.Sentinel(
            hosts,
            sentinel_kwargs=sentinel_kwargs,
            **connection_kwargs,
        )
        return sentinel.master_for(sc["master_name"], socket_timeout=5, decode_responses=True)

    def connect(self) -> redis_lib.Redis:
        mode = self.cfg["redis"]["mode"]
        if mode == "sentinel":
            client = self._connect_sentinel()
        else:
            client = self._connect_direct()

        # Ping – but tolerate BusyLoading (Redis/Valkey is replaying AOF/RDB on startup)
        try:
            client.ping()
        except Exception as e:
            if "loading" not in str(e).lower():
                raise
            logger.debug("Redis is loading dataset – connection OK, will retry reads later")
        self._client = client

        # Detect Valkey vs Redis (skip if still loading)
        try:
            info = client.info("server")
            server_name = info.get("server_name", "").lower()
            redis_version = info.get("redis_version", "")
            if "valkey" in server_name or "valkey" in redis_version.lower():
                self._server_type = "valkey"
            else:
                self._server_type = "redis"
        except Exception as e:
            if "loading" not in str(e).lower():
                raise
            self._server_type = "redis"
        return client

    def get_client(self) -> redis_lib.Redis:
        if self._client is None:
            return self.connect()
        try:
            self._client.ping()
        except Exception as e:
            if "loading" not in str(e).lower():
                return self.connect()
        return self._client

    @property
    def server_type(self) -> str:
        return self._server_type or "redis"

    def _wait_ready(self, timeout: int = 30):
        """Block until Redis finishes loading, or raise after timeout seconds."""
        client = self.get_client()
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                client.ping()
                return   # ready
            except Exception as e:
                if "loading" not in str(e).lower():
                    raise
                remaining = int(deadline - time.time())
                print(f"  Redis is loading dataset, waiting … ({remaining}s left)", flush=True)
                time.sleep(3)
        raise TimeoutError(f"Redis still loading after {timeout}s – try again in a moment")

    def list_keys(self, pattern: str = "*", max_keys: int = 0) -> List[Tuple[str, str]]:
        """Return [(key, type), …].  max_keys=0 means no limit."""
        self._wait_ready(timeout=60)
        client = self.get_client()
        keys = []
        for k in client.scan_iter(pattern, count=100):
            if max_keys and len(keys) >= max_keys:
                break
            try:
                ktype = client.type(k)
                keys.append((k, ktype))
            except Exception:
                pass
        return sorted(keys, key=lambda x: x[0])

    def read_key_as_ips(self, key: str) -> List[str]:
        """Read a Redis key and return a list of unique IPs/strings, one per line."""
        if not key:
            return []
        self._wait_ready(timeout=60)
        client = self.get_client()
        ktype  = client.type(key)
        ips: List[str] = []

        if ktype == "set":
            ips = list(client.smembers(key))
        elif ktype == "zset":
            ips = [m for m, _ in client.zrange(key, 0, -1, withscores=True)]
        elif ktype == "list":
            ips = client.lrange(key, 0, -1)
        elif ktype == "hash":
            ips = list(client.hkeys(key))
        elif ktype == "string":
            val = client.get(key) or ""
            ips = [l.strip() for l in val.splitlines() if l.strip()]
        else:
            logger.warning(f"Key '{key}' has unsupported type '{ktype}'")

        # Deduplicate, preserve original order
        seen = set()
        result = []
        for ip in ips:
            ip = ip.strip()
            if ip and ip not in seen:
                seen.add(ip)
                result.append(ip)
        return result

    def read_keys_as_ips_from_names(self, pattern: str, min_score: int = 0) -> List[str]:
        """
        Scan all keys matching glob pattern, extract IPs from key names.
        If min_score > 0: read each key's string value as an integer, sum per IP,
        and only return IPs whose total >= min_score.
        Handles BunkerWeb 'metrics:badbehavior_counter_ip_<IP>:<bucket>' format.
        """
        self._wait_ready(timeout=60)
        client = self.get_client()

        ip_re = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3})')
        ip_scores: Dict[str, int] = defaultdict(int)

        for key in client.scan_iter(pattern, count=500):
            m = ip_re.search(key)
            if not m:
                continue
            ip = m.group(1)
            if min_score > 0:
                try:
                    val = int(client.get(key) or 0)
                except (ValueError, TypeError):
                    val = 1
                ip_scores[ip] += val
            else:
                ip_scores[ip] = max(ip_scores.get(ip, 0), 1)

        if min_score > 0:
            return [ip for ip, score in ip_scores.items() if score >= min_score]
        return list(ip_scores.keys())

    def add_to_set(self, key: str, values: List[str]):
        """Add values to a Redis set (creates key if needed)."""
        client = self.get_client()
        if values:
            client.sadd(key, *values)

    def read_reports(self, key: str, fmt: str) -> List[Dict[str, Any]]:
        """
        Read reports key.  Each report is a dict with at least:
          {"ip": "...", "endpoint": "...", "pattern": "..."}
        Supported formats: json_list, hash, zset, list, string
        """
        client  = self.get_client()
        reports = []

        if fmt == "json_list" or fmt == "list":
            raw_list = client.lrange(key, 0, -1)
            for entry in raw_list:
                try:
                    obj = json.loads(entry)
                    if isinstance(obj, dict):
                        reports.append(obj)
                    elif isinstance(obj, str):
                        reports.append({"ip": obj, "endpoint": obj, "pattern": obj})
                except (json.JSONDecodeError, TypeError):
                    # Try plain "ip endpoint" format
                    parts = entry.split(None, 1)
                    if parts:
                        reports.append({"ip": parts[0], "endpoint": parts[-1], "pattern": parts[-1]})

        elif fmt == "hash":
            data = client.hgetall(key)
            for field, value in data.items():
                # field = "ip|endpoint", value = count  OR field = ip, value = json
                try:
                    obj = json.loads(value)
                    if isinstance(obj, dict):
                        obj.setdefault("ip", field.split("|")[0])
                        reports.append(obj)
                    else:
                        parts = field.split("|", 1)
                        reports.append({"ip": parts[0], "endpoint": parts[-1], "pattern": parts[-1], "count": int(value or 1)})
                except (json.JSONDecodeError, ValueError):
                    parts = field.split("|", 1)
                    reports.append({"ip": parts[0], "endpoint": parts[-1], "pattern": parts[-1]})

        elif fmt == "zset":
            data = client.zrange(key, 0, -1, withscores=True)
            for member, score in data:
                try:
                    obj = json.loads(member)
                    if isinstance(obj, dict):
                        obj.setdefault("count", int(score))
                        reports.append(obj)
                    else:
                        reports.append({"ip": member.split("|")[0], "endpoint": member, "pattern": member, "count": int(score)})
                except (json.JSONDecodeError, TypeError):
                    reports.append({"ip": member.split("|")[0], "endpoint": member, "pattern": member, "count": int(score)})

        elif fmt == "string":
            raw = client.get(key) or ""
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    reports.append(obj)
                except (json.JSONDecodeError, TypeError):
                    parts = line.split(None, 1)
                    reports.append({"ip": parts[0], "endpoint": parts[-1] if len(parts) > 1 else parts[0], "pattern": parts[-1] if len(parts) > 1 else parts[0]})

        return reports

# ══════════════════════════════════════════════════════════════════════════════
# GitHub manager
# ══════════════════════════════════════════════════════════════════════════════
class GitHubManager:
    API = "https://api.github.com"

    def __init__(self, token: str, repo: str):
        self.token = token
        self.repo  = repo
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": f"{APP}/{VERSION}",
        })

    def _get(self, path: str, **kw) -> requests.Response:
        r = self.session.get(f"{self.API}{path}", **kw)
        r.raise_for_status()
        return r

    def _put(self, path: str, **kw) -> requests.Response:
        r = self.session.put(f"{self.API}{path}", **kw)
        r.raise_for_status()
        return r

    def test_auth(self) -> str:
        """Return login name if token is valid."""
        r = self._get("/user")
        return r.json()["login"]

    def list_repo_files(self, path: str = "") -> List[Dict[str, Any]]:
        """List files/dirs at path in repo."""
        endpoint = f"/repos/{self.repo}/contents/{path}"
        r = self._get(endpoint)
        return r.json()

    def read_file(self, file_path: str) -> Tuple[str, str]:
        """Return (content_decoded, sha) for an existing file."""
        r = self._get(f"/repos/{self.repo}/contents/{file_path}")
        data     = r.json()
        content  = base64.b64decode(data["content"]).decode("utf-8")
        return content, data["sha"]

    def write_file(self, file_path: str, content: str, message: str, sha: Optional[str] = None):
        """Create or update a file.  Pass sha=None to create."""
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        payload: Dict[str, Any] = {
            "message": message,
            "content": encoded,
        }
        if sha:
            payload["sha"] = sha
        self._put(f"/repos/{self.repo}/contents/{file_path}", json=payload)

    def get_file_sha(self, file_path: str) -> Optional[str]:
        try:
            _, sha = self.read_file(file_path)
            return sha
        except requests.HTTPError as e:
            if e.response.status_code == 404:
                return None
            raise

    def push_ip_list(self, file_path: str, ips: List[str], commit_msg: str = "",
                     sha: Optional[str] = None, _sha_looked_up: bool = False):
        """Write sorted, deduplicated IPs to file, one per line.
        Pass sha from a prior get_existing_ips_with_sha call to avoid a second API read."""
        unique = sorted(set(ips))
        content = "\n".join(unique) + ("\n" if unique else "")
        if not _sha_looked_up:
            sha = self.get_file_sha(file_path)
        if not commit_msg:
            commit_msg = f"[{APP}] Update blacklist – {len(unique)} entries – {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}"
        self.write_file(file_path, content, commit_msg, sha)
        return len(unique)

    def get_existing_ips(self, file_path: str) -> Tuple[List[str], Optional[str]]:
        """Read existing file, return (ip_list, sha).
        sha is None when the file does not exist yet (will be created on first push)."""
        try:
            content, sha = self.read_file(file_path)
            return [l.strip() for l in content.splitlines() if l.strip()], sha
        except requests.HTTPError as e:
            if e.response.status_code == 404:
                return [], None
            raise

# ══════════════════════════════════════════════════════════════════════════════
# Pattern analyser
# ══════════════════════════════════════════════════════════════════════════════
class PatternAnalyzer:
    def __init__(self, threshold: int = 30):
        self.threshold = threshold

    def score_endpoint(self, endpoint: str) -> Optional[str]:
        """Return matched pattern name or None."""
        for regex, name in COMPILED_PATTERNS:
            if regex.search(endpoint):
                return name
        return None

    def analyze(self, reports: List[Dict[str, Any]]) -> List[str]:
        """
        Returns list of IPs that should be blacklisted.
        An IP is blacklisted when it has >= threshold hits for the SAME pattern.
        """
        # ip → pattern → count
        ip_pattern_counts: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

        for report in reports:
            ip       = str(report.get("ip", "")).strip()
            endpoint = str(report.get("endpoint", report.get("url", report.get("path", "")))).strip()
            pattern  = report.get("pattern", "")

            if not ip:
                continue

            # Use stored pattern name if provided, else detect
            if not pattern:
                pattern = self.score_endpoint(endpoint) or "unknown"
            else:
                detected = self.score_endpoint(str(pattern))
                if detected:
                    pattern = detected
                elif self.score_endpoint(endpoint):
                    pattern = self.score_endpoint(endpoint)

            count = int(report.get("count", 1))
            ip_pattern_counts[ip][pattern] += count

        blacklist = []
        for ip, pattern_counts in ip_pattern_counts.items():
            for pattern, count in pattern_counts.items():
                if count >= self.threshold and pattern != "unknown":
                    logger.info(f"[analyze] Blacklisting {ip} – pattern '{pattern}' hit {count}× (>= {self.threshold})")
                    blacklist.append(ip)
                    break   # one match per IP is enough

        return blacklist

# ══════════════════════════════════════════════════════════════════════════════
# BunkerWeb CLI helper
# ══════════════════════════════════════════════════════════════════════════════

# Private / reserved IP ranges – never add these to a blacklist
_PRIVATE_IP_RE = re.compile(
    r'^(?:10\.|127\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|0\.|224\.|225\.|226\.|227\.|228\.|229\.|230\.|231\.|232\.|233\.|234\.|235\.|236\.|237\.|238\.|239\.)'
)

def _run_cmd_with_pty(cmd: List[str], timeout: int) -> Tuple[str, int]:
    """Run cmd inside a pseudo-TTY so that rich-based CLIs (like bwcli) write their
    formatted output to the captured pipe instead of /dev/tty.
    Returns (combined_output_str, returncode).  ANSI escape codes are stripped."""
    import pty
    import select as _select

    _ansi_re = re.compile(
        rb'\x1b(?:'
        rb'\[[0-9;?]*[A-Za-z]'          # CSI  \x1b[...m / \x1b[A etc.
        rb'|\([0-9A-Za-z]'              # charset \x1b(B
        rb'|\][^\x07\x1b]*(?:\x07|\x1b\\)'  # OSC  \x1b]...\a
        rb'|[A-Z\\]'                    # simple 2-char escapes
        rb')'
        rb'|\r'                         # carriage returns (pty turns \n into \r\n)
    )

    master_fd, slave_fd = pty.openpty()
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
    except FileNotFoundError:
        os.close(master_fd)
        os.close(slave_fd)
        raise

    os.close(slave_fd)   # hand slave entirely to child; we read from master only

    chunks: List[bytes] = []
    deadline = time.time() + timeout

    while True:
        wait = max(0.05, deadline - time.time())
        try:
            rlist, _, _ = _select.select([master_fd], [], [], wait)
        except (OSError, ValueError):
            break

        if rlist:
            try:
                data = os.read(master_fd, 4096)
                if data:
                    chunks.append(data)
            except OSError:
                # EIO = child closed slave end → EOF
                break
        else:
            if proc.poll() is not None:
                # Process finished – drain any buffered bytes
                try:
                    while True:
                        r2, _, _ = _select.select([master_fd], [], [], 0.1)
                        if not r2:
                            break
                        d = os.read(master_fd, 4096)
                        if not d:
                            break
                        chunks.append(d)
                except OSError:
                    pass
                break
            if time.time() >= deadline:
                proc.kill()
                raise subprocess.TimeoutExpired(cmd, timeout)

    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass

    raw = _ansi_re.sub(b'', b''.join(chunks))
    return raw.decode('utf-8', errors='replace'), proc.returncode


def _run_bwcli_bans(container: Optional[str] = None, use_sudo: bool = False,
                    _retried: bool = False, timeout: int = 120) -> Tuple[List[str], bool]:
    """
    Run 'bwcli bans' and return (ips, actually_used_sudo).
    Uses a pseudo-TTY so rich-formatted output is captured in full.
    Auto-retries once with sudo on exit 126 (permission denied).
    Private/internal IPs are excluded from the result.
    """
    ip_re = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
    if container:
        cmd = ["docker", "exec", container, "bwcli", "bans"]
    else:
        cmd = ["bwcli", "bans"]
    if use_sudo and not container:
        cmd = ["sudo"] + cmd
    logger.debug(f"[bwcli] Running: {' '.join(cmd)}")
    try:
        output, returncode = _run_cmd_with_pty(cmd, timeout)
        logger.debug(f"[bwcli] Exit code: {returncode}")
        logger.debug(f"[bwcli] Raw output:\n{output.strip() or '(empty)'}")
        if returncode != 0:
            msg = output.strip()[:200]
            logger.warning(f"[bwcli] Command exited with code {returncode}: {msg}")
            # Permission denied – auto-retry once with sudo and tell the caller
            if returncode == 126 and not use_sudo and not container and not _retried:
                logger.warning("[bwcli] Permission denied – retrying with sudo (will save permanently)")
                ips, _ = _run_bwcli_bans(container, use_sudo=True, _retried=True, timeout=timeout)
                return ips, True   # caller sees sudo was needed → saves to config
            # Still failing after sudo or other fatal error – raise to stop retries
            if returncode == 126 or "permission denied" in output.lower():
                raise RuntimeError(
                    f"bwcli permission denied (exit {returncode}). "
                    "Enable sudo permanently: redis2github edit-job"
                )
        seen: set = set()
        ips: List[str] = []
        for m in ip_re.finditer(output):
            ip = m.group(1)
            if ip not in seen and not _PRIVATE_IP_RE.match(ip):
                seen.add(ip)
                ips.append(ip)
        return ips, use_sudo
    except FileNotFoundError:
        hint = " (or specify a Docker container name)" if not container else ""
        raise RuntimeError(f"bwcli not found in PATH{hint}. Is BunkerWeb installed?")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"bwcli bans timed out after {timeout}s")


# ══════════════════════════════════════════════════════════════════════════════
# Sync engine
# ══════════════════════════════════════════════════════════════════════════════
class SyncEngine:
    def __init__(self, cfg: Dict[str, Any], conf_mgr: ConfigManager):
        self.cfg      = cfg
        self.conf_mgr = conf_mgr
        self._redis   = RedisManager(cfg, conf_mgr)
        self._gh_cache: Optional[GitHubManager] = None

    def _github(self) -> GitHubManager:
        if self._gh_cache is None:
            token = self.conf_mgr.get_github_token(self.cfg)
            if not token:
                raise ValueError("GitHub token not configured.  Run: redis2github setup")
            repo = self.cfg["github"].get("repo")
            if not repo:
                raise ValueError("GitHub repo not configured.  Run: redis2github setup")
            self._gh_cache = GitHubManager(token, repo)
        return self._gh_cache

    def run_job(self, job: Dict[str, Any]) -> int:
        """Sync one job.  Returns number of IPs pushed."""
        redis_key   = job["redis_key"]
        gh_file     = job["github_file"]
        source_mode = job.get("source_mode", "value")
        gh          = self._github()

        # Read IPs from source
        if source_mode == "bwcli":
            container    = job.get("bwcli_container") or None
            use_sudo     = bool(job.get("bwcli_sudo", False))
            max_retries  = int(job.get("bwcli_retries", 5))
            retry_delay  = int(job.get("bwcli_retry_delay", 5))
            bwcli_timeout = int(job.get("bwcli_timeout", 120))
            new_ips: List[str] = []
            for attempt in range(1, max_retries + 1):
                try:
                    result_ips, actually_used_sudo = _run_bwcli_bans(
                        container, use_sudo=use_sudo, timeout=bwcli_timeout
                    )
                    if result_ips:
                        new_ips = result_ips
                        logger.info(f"[job:{job['id']}] bwcli returned {len(new_ips)} IPs (attempt {attempt})")
                        # Persist sudo=True so future runs start with sudo immediately
                        if actually_used_sudo and not use_sudo:
                            logger.info(f"[job:{job['id']}] Saving bwcli_sudo=True to config permanently")
                            job["bwcli_sudo"] = True
                        break
                    else:
                        logger.warning(f"[job:{job['id']}] bwcli returned 0 IPs (attempt {attempt}/{max_retries}), retrying in {retry_delay}s …")
                        if attempt < max_retries:
                            time.sleep(retry_delay)
                except RuntimeError as e:
                    logger.error(f"[job:{job['id']}] bwcli error (not retrying): {e}")
                    break
                except Exception as e:
                    logger.error(f"[job:{job['id']}] bwcli attempt {attempt}/{max_retries} failed: {e}")
                    if attempt < max_retries:
                        time.sleep(retry_delay)
            if not new_ips:
                logger.error(f"[job:{job['id']}] bwcli returned 0 IPs after {max_retries} attempt(s) – skipping push")
            # Optionally also merge a Redis key (e.g. bw_bans set)
            if redis_key:
                try:
                    redis_ips = self._redis.read_key_as_ips(redis_key)
                    before = len(new_ips)
                    new_ips = list(set(new_ips) | set(redis_ips))
                    logger.info(f"[job:{job['id']}] Redis key '{redis_key}' added {len(new_ips)-before} more IPs")
                except Exception as e:
                    logger.warning(f"[job:{job['id']}] Could not read Redis key '{redis_key}': {e}")
        elif source_mode == "key_names":
            min_score = int(job.get("min_score", 0))
            new_ips = self._redis.read_keys_as_ips_from_names(redis_key, min_score)
        else:
            new_ips = self._redis.read_key_as_ips(redis_key)

        if not new_ips:
            logger.debug(f"[job:{job['id']}] No IPs found – skipping")
            return 0

        # Read existing GitHub file and merge (accumulate – never overwrite).
        # IMPORTANT: if the read fails for any reason other than 404 (file not yet
        # created), we abort the push entirely rather than risk writing only new_ips
        # and losing previously accumulated entries.
        try:
            existing, file_sha = gh.get_existing_ips(gh_file)
        except Exception as e:
            logger.error(
                f"[job:{job['id']}] Cannot read existing GitHub file '{gh_file}': {e} "
                "– push aborted to prevent overwriting accumulated data"
            )
            return 0

        existing_set = set(existing)
        new_ips_set  = set(new_ips)
        new_only = new_ips_set - existing_set
        merged   = list(existing_set | new_ips_set)
        logger.info(
            f"[job:{job['id']}] '{gh_file}': {len(existing_set)} existing"
            f" + {len(new_only)} new = {len(merged)} total"
        )
        if not new_only and existing_set:
            logger.info(f"[job:{job['id']}] No new IPs – file already up-to-date, skipping commit")
            return len(merged)
        count = gh.push_ip_list(gh_file, merged, sha=file_sha, _sha_looked_up=True)
        logger.info(f"[job:{job['id']}] Committed {count} IPs → '{gh_file}'")
        return count

    def run_analysis(self) -> int:
        """Run pattern analysis and blacklist matching IPs.  Returns count added."""
        an   = self.cfg.get("analysis", {})
        if not an.get("enabled"):
            return 0

        rkey  = an.get("reports_key", "reports")
        rfmt  = an.get("reports_format", "json_list")
        jid   = an.get("blacklist_job_id")
        thresh= an.get("threshold", 30)

        if not jid:
            logger.warning("[analyze] No blacklist_job_id set – cannot write results")
            return 0

        # Find target job
        job = next((j for j in self.cfg.get("jobs", []) if j["id"] == jid), None)
        if not job:
            logger.warning(f"[analyze] blacklist_job_id '{jid}' not found in jobs")
            return 0

        # Read & analyse reports
        try:
            reports   = self._redis.read_reports(rkey, rfmt)
        except Exception as e:
            logger.error(f"[analyze] Failed to read reports key '{rkey}': {e}")
            return 0

        if not reports:
            logger.debug(f"[analyze] Reports key '{rkey}' is empty")
            return 0

        analyzer  = PatternAnalyzer(threshold=thresh)
        to_add    = analyzer.analyze(reports)
        if not to_add:
            logger.debug("[analyze] No new IPs to blacklist from analysis")
            return 0

        # Add to Redis key used by the chosen job
        try:
            self._redis.add_to_set(job["redis_key"], to_add)
        except Exception as e:
            logger.error(f"[analyze] Failed to add IPs to Redis key: {e}")

        # Immediately sync that job to GitHub
        try:
            self.run_job(job)
        except Exception as e:
            logger.error(f"[analyze] Sync after analysis failed: {e}")

        # Update last_run
        self.cfg["analysis"]["last_run"] = datetime.now(timezone.utc).isoformat()
        ConfigManager().save(self.cfg)

        logger.info(f"[analyze] Added {len(to_add)} IPs to blacklist")
        return len(to_add)

# ══════════════════════════════════════════════════════════════════════════════
# Background scheduler (daemon mode)
# ══════════════════════════════════════════════════════════════════════════════
class Scheduler:
    def __init__(self, engine: SyncEngine, conf_mgr: ConfigManager):
        self.engine    = engine
        self.conf_mgr  = conf_mgr
        self._stop_evt = threading.Event()
        self._threads: List[threading.Thread] = []
        self._cfg_lock = threading.Lock()   # guards config saves from multiple threads

    def _job_loop(self, job: Dict[str, Any]):
        interval = int(job.get("interval", 30))
        jid      = job["id"]

        # Resume from last_sync: if the daemon restarted before the next interval was
        # due, wait only the remaining time instead of starting a full cycle immediately.
        initial_wait = 0.0
        last_sync = job.get("last_sync")
        if last_sync:
            try:
                last_dt = datetime.fromisoformat(last_sync)
                elapsed = (datetime.now(timezone.utc) - last_dt).total_seconds()
                initial_wait = max(0.0, interval - elapsed)
            except Exception:
                pass
        if initial_wait > 0:
            logger.info(f"[scheduler] Job '{jid}' resuming – next run in {int(initial_wait)}s (interval={interval}s)")
            self._stop_evt.wait(initial_wait)
        else:
            logger.info(f"[scheduler] Job '{jid}' starting (interval={interval}s)")

        while not self._stop_evt.is_set():
            try:
                self.engine.run_job(job)
                # Persist last_sync so a restart can resume at the right time
                job["last_sync"] = datetime.now(timezone.utc).isoformat()
                with self._cfg_lock:
                    self.conf_mgr.save(self.engine.cfg)
            except Exception as e:
                logger.error(f"[scheduler] Job '{jid}' error: {e}")
            self._stop_evt.wait(interval)

    def _analysis_loop(self):
        interval = int(self.engine.cfg.get("analysis", {}).get("interval", 300))
        logger.info(f"[scheduler] Analysis loop starting (interval={interval}s)")
        while not self._stop_evt.is_set():
            try:
                self.engine.run_analysis()
            except Exception as e:
                logger.error(f"[scheduler] Analysis error: {e}")
            self._stop_evt.wait(interval)

    def start(self):
        cfg  = self.engine.cfg
        jobs = cfg.get("jobs", [])
        if not jobs:
            logger.warning("No sync jobs configured.  Run: redis2github add-job")

        for job in jobs:
            t = threading.Thread(target=self._job_loop, args=(job,), daemon=True, name=f"job-{job['id']}")
            t.start()
            self._threads.append(t)

        an = cfg.get("analysis", {})
        if an.get("enabled"):
            t = threading.Thread(target=self._analysis_loop, daemon=True, name="analysis")
            t.start()
            self._threads.append(t)

        # Write PID
        PID_FILE.write_text(str(os.getpid()))
        logger.info(f"[daemon] Started (PID {os.getpid()}) – {len(jobs)} job(s)")

    def wait_for_stop(self):
        def _sigterm(sig, frame):
            logger.info("[daemon] SIGTERM received – shutting down")
            self.stop()
        signal.signal(signal.SIGTERM, _sigterm)
        signal.signal(signal.SIGINT,  _sigterm)
        self._stop_evt.wait()

    def stop(self):
        self._stop_evt.set()
        if PID_FILE.exists():
            PID_FILE.unlink(missing_ok=True)

# ══════════════════════════════════════════════════════════════════════════════
# Interactive helpers
# ══════════════════════════════════════════════════════════════════════════════
def _ask(prompt: str, default: str = "") -> str:
    disp = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{disp}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)
    return val if val else default

def _ask_yes(prompt: str, default: bool = True) -> bool:
    suffix = " [Y/n]" if default else " [y/N]"
    raw = _ask(prompt + suffix, "")
    if not raw:
        return default
    return raw.lower() in ("y", "yes")

def _pick(items: List[str], prompt: str = "Choose") -> int:
    for i, item in enumerate(items, 1):
        print(f"  {i:>3}. {item}")
    while True:
        raw = _ask(f"{prompt} (1-{len(items)})")
        try:
            idx = int(raw) - 1
            if 0 <= idx < len(items):
                return idx
        except ValueError:
            pass
        print(f"  Please enter a number between 1 and {len(items)}")

def _unique_job_id(jobs: List[Dict]) -> str:
    existing = {j["id"] for j in jobs}
    i = 1
    while f"job{i}" in existing:
        i += 1
    return f"job{i}"

# ══════════════════════════════════════════════════════════════════════════════
# CLI command implementations
# ══════════════════════════════════════════════════════════════════════════════
def cmd_setup(args, conf_mgr: ConfigManager):
    """Interactive setup wizard."""
    print("\n━━━  redis2github setup wizard  ━━━\n")
    cfg = conf_mgr.load()

    # ── Redis / Sentinel ────────────────────────────────────────────────────
    print("── Redis / Sentinel / Valkey connection ──")
    mode = _ask("Mode (direct / sentinel)", cfg["redis"]["mode"])
    while mode not in ("direct", "sentinel"):
        mode = _ask("Please enter 'direct' or 'sentinel'", "direct")
    cfg["redis"]["mode"] = mode

    if mode == "direct":
        cfg["redis"]["host"] = _ask("Redis host", cfg["redis"]["host"])
        cfg["redis"]["port"] = int(_ask("Redis port", str(cfg["redis"]["port"])))
        cfg["redis"]["db"]   = int(_ask("Redis DB number", str(cfg["redis"].get("db", 0))))
        use_pass = _ask_yes("Does Redis require a password?", cfg["redis"].get("password") is not None)
        if use_pass:
            import getpass
            pw = getpass.getpass("Redis password: ")
            if pw:
                conf_mgr.set_redis_password(cfg, pw, sentinel=False)
        else:
            cfg["redis"]["password"] = None
        use_user = _ask_yes("Does Redis require a username (ACL)?", cfg["redis"].get("username") is not None)
        if use_user:
            cfg["redis"]["username"] = _ask("Redis username", cfg["redis"].get("username") or "")
        else:
            cfg["redis"]["username"] = None
    else:
        # Sentinel
        sc = cfg["redis"]["sentinel"]
        raw_hosts = _ask("Sentinel host:port (comma-separated)", ",".join(f"{h[0]}:{h[1]}" for h in sc["hosts"]))
        parsed_hosts = []
        for part in raw_hosts.split(","):
            part = part.strip()
            if ":" in part:
                h, p = part.rsplit(":", 1)
                parsed_hosts.append([h.strip(), int(p.strip())])
            else:
                parsed_hosts.append([part, 26379])
        sc["hosts"]       = parsed_hosts
        sc["master_name"] = _ask("Sentinel master name", sc.get("master_name", "mymaster"))

        use_s_pass = _ask_yes("Does Sentinel itself require a password?", sc.get("sentinel_password") is not None)
        if use_s_pass:
            import getpass
            sp = getpass.getpass("Sentinel password: ")
            if sp:
                conf_mgr.set_sentinel_password(cfg, sp)
        else:
            cfg["redis"]["sentinel"]["sentinel_password"] = None

        use_r_pass = _ask_yes("Does the Redis master require a password?", sc.get("redis_password") is not None)
        if use_r_pass:
            import getpass
            rp = getpass.getpass("Redis master password: ")
            if rp:
                conf_mgr.set_redis_password(cfg, rp, sentinel=True)
        else:
            cfg["redis"]["sentinel"]["redis_password"] = None

        use_r_user = _ask_yes("Does Redis master require a username (ACL)?", sc.get("redis_username") is not None)
        if use_r_user:
            cfg["redis"]["sentinel"]["redis_username"] = _ask("Redis username", sc.get("redis_username") or "")
        else:
            cfg["redis"]["sentinel"]["redis_username"] = None

    # Test Redis connection
    print("\nTesting Redis connection …")
    rm = RedisManager(cfg, conf_mgr)
    try:
        rm.connect()
        print(f"  ✓ Connected to {rm.server_type.upper()} successfully")
    except Exception as e:
        if "loading" in str(e).lower():
            print("  ✓ Connected – Redis is still loading its dataset (this is temporary, will be ready shortly)")
        else:
            print(f"  ✗ Connection failed: {e}")
            if not _ask_yes("Continue anyway?", False):
                print("Aborted.")
                return

    # ── GitHub ─────────────────────────────────────────────────────────────
    print("\n── GitHub credentials ──")
    print("  Create a token at: https://github.com/settings/tokens")
    print("  Required scopes: repo (or contents:write for fine-grained token)")
    import getpass
    current_token = conf_mgr.get_github_token(cfg)
    if current_token:
        change = _ask_yes("A GitHub token is already stored.  Replace it?", False)
        if change:
            current_token = None
    if not current_token:
        token = getpass.getpass("GitHub personal access token: ").strip()
        if token:
            conf_mgr.set_github_token(cfg, token)
        else:
            print("  No token entered – skipping")

    repo = _ask("GitHub repo (owner/repo)", cfg["github"].get("repo") or "")
    if repo:
        cfg["github"]["repo"] = repo

    # Test GitHub
    token = conf_mgr.get_github_token(cfg)
    if token and cfg["github"].get("repo"):
        print("\nTesting GitHub connection …")
        try:
            gh   = GitHubManager(token, cfg["github"]["repo"])
            user = gh.test_auth()
            print(f"  ✓ Authenticated as '{user}', repo '{cfg['github']['repo']}'")
        except Exception as e:
            print(f"  ✗ GitHub error: {e}")

    conf_mgr.save(cfg)
    print("\n✓ Configuration saved.")

    # ── Optionally set up first sync job ───────────────��────────────────────
    if _ask_yes("\nWould you like to add a sync job now?", True):
        cmd_add_job(args, conf_mgr, cfg_in=cfg)

    # ── Optionally set up pattern analysis ──────────────────────────────────
    if _ask_yes("\nWould you like to enable automatic pattern analysis?", False):
        cmd_setup_analysis(args, conf_mgr, cfg_in=cfg)

    print("\n  Run 'redis2github start' to start the background daemon.")
    print("  Run 'redis2github status' to check status.\n")


def cmd_add_job(args, conf_mgr: ConfigManager, cfg_in: Optional[Dict] = None):
    """Add a new sync job interactively."""
    cfg  = cfg_in or conf_mgr.load()

    print("\n── Add sync job ──")

    # ── Choose source mode FIRST ────────────────────────────────────────────
    print("\n  Source mode:")
    print("    1. value     – read the value of one Redis key (set/list/zset/hash/string)")
    print("    2. key_names – scan keys matching a glob pattern, extract IPs from key names")
    print("       e.g. BunkerWeb bad-behavior: metrics:badbehavior_counter_ip_*")
    print("    3. bwcli     – read active bans from BunkerWeb (bwcli bans + Redis merge)")
    src_raw = _ask("Source mode (1=value / 2=key_names / 3=bwcli)", "1")
    if src_raw.strip() in ("3", "bwcli"):
        source_mode = "bwcli"
    elif src_raw.strip() in ("2", "key_names"):
        source_mode = "key_names"
    else:
        source_mode = "value"

    # ── Choose redis key / pattern ──────────────────────────────────────────
    redis_key = ""
    bwcli_container = ""
    bwcli_retries     = 5
    bwcli_retry_delay = 5
    bwcli_sudo        = False
    if source_mode == "bwcli":
        bwcli_container = _ask("Docker container name (leave empty if bwcli is in PATH)", "")
        if bwcli_container.strip():
            print(f"  Will run: docker exec {bwcli_container.strip()} bwcli bans")
        else:
            bwcli_sudo = _ask_yes("Run bwcli with sudo? (needed if bwcli requires root)", False)
            print(f"  Will run: {'sudo ' if bwcli_sudo else ''}bwcli bans")
        try:
            bwcli_retries = int(_ask("Retries if bwcli bans returns 0 IPs (default 5)", "5"))
        except ValueError:
            bwcli_retries = 5
        try:
            bwcli_retry_delay = int(_ask("Seconds between retries (default 5)", "5"))
        except ValueError:
            bwcli_retry_delay = 5
        # Optionally also pull from a Redis key and merge
        print("\n  Optionally also merge IPs from a Redis key (e.g. bw_bans set).")
        print("  Leave empty to use bwcli only.")
        redis_key = _ask("Redis key to merge (optional, press Enter to skip)", "")
    elif source_mode == "value":
        rm = RedisManager(cfg, conf_mgr)
        print("\nFetching Redis keys …")
        try:
            keys = rm.list_keys()
        except Exception as e:
            print(f"  Could not list keys: {e}")
            keys = []

        if keys:
            print(f"  Found {len(keys)} key(s):\n")
            key_strs = [f"{k}  [{t}]" for k, t in keys]
            key_strs.append("[ Enter key name manually ]")
            idx = _pick(key_strs, "Choose Redis key to sync")
            if idx == len(keys):
                while not redis_key.strip():
                    redis_key = _ask("Redis key name (required)")
                    if not redis_key.strip():
                        print("  Key name cannot be empty.")
            else:
                redis_key = keys[idx][0]
        else:
            print("  (no keys found – enter name manually)")
            while not redis_key.strip():
                redis_key = _ask("Redis key name (required)")
                if not redis_key.strip():
                    print("  Key name cannot be empty.")
    else:
        # key_names mode – ask for a glob pattern, not a single key
        print("\n  Enter a glob pattern to scan for IPs in key names.")
        print("  Examples:")
        print("    metrics:badbehavior_counter_ip_*   BunkerWeb bad-behavior IP counters")
        print("    bw_bans_*                           BunkerWeb ban keys (if present)")
        print("    ban:*                               Custom ban key namespace")
        while not redis_key.strip():
            redis_key = _ask("Key glob pattern (required)", "metrics:badbehavior_counter_ip_*")
            if not redis_key.strip():
                print("  Pattern cannot be empty.")

    # ── min_score (key_names only) ─────────────────────────────────────────
    min_score = 0
    if source_mode == "key_names":
        ms_raw = _ask("Minimum total hit count per IP to include (0 = include all)", "0")
        try:
            min_score = int(ms_raw)
        except ValueError:
            min_score = 0
        if min_score:
            print(f"  IPs with total hits < {min_score} will be skipped")

    # GitHub file
    token = conf_mgr.get_github_token(cfg)
    repo  = cfg["github"].get("repo")
    gh_file = ""
    if token and repo:
        try:
            gh    = GitHubManager(token, repo)
            items = gh.list_repo_files()
            files = [i["path"] for i in items if isinstance(i, dict) and i.get("type") == "file"]
            print(f"\n  Existing files in {repo}:")
            options = ["[ Create new file ]"] + files
            idx2 = _pick(options, "Choose destination file")
            if idx2 == 0:
                gh_file = _ask("New file path in repo (e.g. blacklist/ips.txt)")
            else:
                gh_file = files[idx2 - 1]
        except Exception as e:
            print(f"  Could not list repo files: {e}")

    if not gh_file:
        gh_file = _ask("GitHub file path in repo (e.g. blacklist/ips.txt)")

    interval_raw = _ask("Sync interval in seconds", "30")
    try:
        interval = int(interval_raw)
    except ValueError:
        interval = 30

    job = {
        "id":                 _unique_job_id(cfg.get("jobs", [])),
        "redis_key":          redis_key.strip(),
        "github_file":        gh_file,
        "interval":           interval,
        "source_mode":        source_mode,
        "min_score":          min_score,
        "bwcli_container":    bwcli_container.strip() if source_mode == "bwcli" else "",
        "bwcli_sudo":         bwcli_sudo         if source_mode == "bwcli" else False,
        "bwcli_retries":      bwcli_retries      if source_mode == "bwcli" else 5,
        "bwcli_retry_delay":  bwcli_retry_delay  if source_mode == "bwcli" else 5,
        "last_sync":          None,
        "enabled":            True,
    }
    cfg.setdefault("jobs", []).append(job)
    conf_mgr.save(cfg)
    print(f"\n  ✓ Job '{job['id']}' added: '{redis_key}' → '{gh_file}' every {interval}s")

    # Offer initial copy
    if _ask_yes("\nCopy all current IPs from Redis to GitHub now?", True):
        engine = SyncEngine(cfg, conf_mgr)
        try:
            count = engine.run_job(job)
            print(f"  ✓ {count} IP(s) pushed to GitHub")
            conf_mgr.save(cfg)   # persist any auto-detected settings (e.g. bwcli_sudo)
        except Exception as e:
            print(f"  ✗ Sync failed: {e}")


def cmd_setup_analysis(args, conf_mgr: ConfigManager, cfg_in: Optional[Dict] = None):
    """Configure pattern analysis interactively."""
    cfg = cfg_in or conf_mgr.load()
    an  = cfg.setdefault("analysis", {})

    print("\n── Pattern analysis setup ──")
    print("  The analyser reads a Redis key containing request reports.")
    print("  If an IP hits a suspicious endpoint pattern >= threshold times,")
    print("  it is automatically added to a blacklist key and pushed to GitHub.\n")
    print("  Supported report formats:")
    print("    json_list – Redis LIST, each entry is a JSON object {ip, endpoint, ...}")
    print("    hash      – Redis HASH, field = 'ip|endpoint', value = count (or JSON)")
    print("    zset      – Redis ZSET, member = 'ip|endpoint', score = count (or JSON)")
    print("    list      – Redis LIST, each entry is 'ip endpoint' or JSON")
    print("    string    – Redis STRING, newline-separated JSON or 'ip endpoint' lines\n")

    an["reports_key"]    = _ask("Redis key for reports", an.get("reports_key", "reports"))
    fmt_opts = ["json_list", "hash", "zset", "list", "string"]
    fmt_idx  = _pick(fmt_opts, f"Report format (current: {an.get('reports_format','json_list')})")
    an["reports_format"] = fmt_opts[fmt_idx]
    an["threshold"]      = int(_ask("Hits before blacklisting", str(an.get("threshold", 30))))
    an["interval"]       = int(_ask("Analysis interval (seconds)", str(an.get("interval", 300))))

    jobs = cfg.get("jobs", [])
    if not jobs:
        print("  No sync jobs configured yet.  Add a job first with: redis2github add-job")
    else:
        print("\n  Which job's Redis key should blacklisted IPs be added to?")
        job_strs = [f"{j['id']}: {j['redis_key']} → {j['github_file']}" for j in jobs]
        jidx = _pick(job_strs, "Choose job")
        an["blacklist_job_id"] = jobs[jidx]["id"]

    an["enabled"] = True
    conf_mgr.save(cfg)
    print("\n  ✓ Pattern analysis configured and enabled.")


def cmd_sync_now(args, conf_mgr: ConfigManager):
    """Manually run all sync jobs once."""
    cfg    = conf_mgr.load()
    engine = SyncEngine(cfg, conf_mgr)
    jobs   = cfg.get("jobs", [])
    if not jobs:
        print("No jobs configured.  Run: redis2github add-job")
        return
    for job in jobs:
        if not job.get("enabled", True):
            print(f"  [skip] Job '{job['id']}' is disabled")
            continue
        try:
            count = engine.run_job(job)
            print(f"  ✓ Job '{job['id']}': {count} IP(s) pushed")
        except Exception as e:
            print(f"  ✗ Job '{job['id']}': {e}")

    # Persist any settings auto-detected during the run (e.g. bwcli_sudo=True, last_sync)
    conf_mgr.save(cfg)

    # Warn clearly if daemon is not running – sync ran once but nothing will repeat
    daemon_running = False
    if PID_FILE.exists():
        try:
            os.kill(int(PID_FILE.read_text().strip()), 0)
            daemon_running = True
        except (OSError, ValueError):
            pass
    if not daemon_running:
        print("\n  ── Daemon is NOT running ──────────────────────────────────")
        print("  Jobs ran once only.  To run on your configured schedule:")
        print()
        print("    redis2github start --background    (runs until reboot)")
        print()
        print("  To survive reboots automatically (run once):")
        print("    redis2github install-service")
        print("    sudo loginctl enable-linger $USER")
        print("  ────────────────────────────────────────────────────────────")


def cmd_analyze_now(args, conf_mgr: ConfigManager):
    """Manually run pattern analysis once."""
    cfg    = conf_mgr.load()
    if not cfg.get("analysis", {}).get("enabled"):
        print("Analysis is not enabled.  Run: redis2github setup-analysis")
        return
    engine = SyncEngine(cfg, conf_mgr)
    count  = engine.run_analysis()
    print(f"  ✓ Analysis complete – {count} IP(s) added to blacklist")


def cmd_start(args, conf_mgr: ConfigManager):
    """Start the background daemon (foreground with systemd integration)."""
    cfg = conf_mgr.load()

    # Check if already running
    if PID_FILE.exists():
        pid = PID_FILE.read_text().strip()
        try:
            os.kill(int(pid), 0)
            print(f"Daemon already running (PID {pid}).  Use 'redis2github stop' first.")
            return
        except (OSError, ValueError):
            PID_FILE.unlink(missing_ok=True)

    # When invoked from an interactive terminal (not systemd/pipe), default to
    # background so the shell prompt is returned immediately.
    # When invoked from systemd the stdin is not a TTY, so we stay in foreground.
    if not args.background and sys.stdin.isatty():
        args.background = True
        print(f"Starting daemon in background…")
        print(f"  Follow logs : redis2github logs -f")
        print(f"  Stop daemon : redis2github stop")

    if args.background or getattr(args, 'detach', False):
        # Fork to background
        pid = os.fork()
        if pid > 0:
            print(f"  PID {pid}")
            return
        # Child
        os.setsid()
        log_fh = open(LOG_FILE, "a")
        sys.stdout = log_fh
        sys.stderr = log_fh
        # The parent's logging StreamHandler still points to the now-closed terminal.
        # Remove all inherited handlers so _setup_logging() starts clean.
        root = logging.getLogger()
        for h in root.handlers[:]:
            try:
                h.close()
            except Exception:
                pass
            root.removeHandler(h)

    _setup_logging()
    engine    = SyncEngine(cfg, conf_mgr)
    scheduler = Scheduler(engine, conf_mgr)
    scheduler.start()
    print(f"redis2github daemon running – {len(cfg.get('jobs',[]))} job(s) configured")
    scheduler.wait_for_stop()


def cmd_stop(args, conf_mgr: ConfigManager):
    """Stop the background daemon."""
    if not PID_FILE.exists():
        print("Daemon is not running (no PID file found)")
        return
    pid = PID_FILE.read_text().strip()
    try:
        os.kill(int(pid), signal.SIGTERM)
        print(f"Sent SIGTERM to daemon (PID {pid})")
    except ProcessLookupError:
        print(f"Process {pid} not found – removing stale PID file")
        PID_FILE.unlink(missing_ok=True)
    except ValueError:
        print("Invalid PID file")
        PID_FILE.unlink(missing_ok=True)


def cmd_status(args, conf_mgr: ConfigManager):
    """Show daemon status and job configuration."""
    cfg  = conf_mgr.load()
    jobs = cfg.get("jobs", [])
    an   = cfg.get("analysis", {})

    print(f"\n  redis2github v{VERSION}\n")

    # Daemon
    running = False
    if PID_FILE.exists():
        pid = PID_FILE.read_text().strip()
        try:
            os.kill(int(pid), 0)
            running = True
            print(f"  Daemon:   RUNNING (PID {pid})")
        except (OSError, ValueError):
            print(f"  Daemon:   STOPPED (stale PID file)")
            PID_FILE.unlink(missing_ok=True)
    else:
        print(f"  Daemon:   STOPPED")

    # Connection
    print(f"  Mode:     {cfg['redis']['mode'].upper()}")
    if cfg['redis']['mode'] == 'direct':
        print(f"  Redis:    {cfg['redis']['host']}:{cfg['redis']['port']} db={cfg['redis'].get('db',0)}")
    else:
        hosts_str = ", ".join(f"{h[0]}:{h[1]}" for h in cfg['redis']['sentinel']['hosts'])
        print(f"  Sentinel: {hosts_str} master='{cfg['redis']['sentinel']['master_name']}'")
    print(f"  Repo:     {cfg['github'].get('repo', '(not set)')}")
    print(f"  Token:    {'set' if cfg['github'].get('token') else 'NOT SET'}")

    # Jobs
    print(f"\n  Sync jobs ({len(jobs)}):")
    if not jobs:
        print("    (none – run: redis2github add-job)")
    for j in jobs:
        status = "enabled" if j.get("enabled", True) else "DISABLED"
        mode = j.get("source_mode", "value")
        if mode == "bwcli":
            ctr = j.get("bwcli_container") or ""
            src = f"bwcli:{ctr}" if ctr else "bwcli"
            if j.get("redis_key"):
                src += f" + redis:{j['redis_key']}"
            src += f"  retries={j.get('bwcli_retries',5)} delay={j.get('bwcli_retry_delay',5)}s"
        elif mode == "key_names":
            src = f"keys:{j['redis_key']}"
        else:
            src = j["redis_key"]
        print(f"    [{j['id']}] {src} → {j['github_file']}  every {j['interval']}s  [{status}]")
        if j.get("last_sync"):
            print(f"           last sync: {j['last_sync']}")

    # Analysis
    print(f"\n  Pattern analysis: {'ENABLED' if an.get('enabled') else 'disabled'}")
    if an.get("enabled"):
        print(f"    reports key:  {an.get('reports_key')}")
        print(f"    format:       {an.get('reports_format')}")
        print(f"    threshold:    {an.get('threshold')} hits")
        print(f"    interval:     {an.get('interval')}s")
        print(f"    target job:   {an.get('blacklist_job_id')}")
        if an.get("last_run"):
            print(f"    last run:     {an.get('last_run')}")
    print()


def cmd_test_bwcli(args, conf_mgr: ConfigManager):
    """Run bwcli bans and show raw output + parsed IPs for diagnosis."""
    container = getattr(args, "container", "") or ""
    use_sudo  = getattr(args, "sudo", False)
    ip_re     = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')

    if container:
        cmd = ["docker", "exec", container, "bwcli", "bans"]
    else:
        cmd = ["bwcli", "bans"]
    if use_sudo and not container:
        cmd = ["sudo"] + cmd

    print(f"\n  Running: {' '.join(cmd)}\n")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        output = result.stdout + result.stderr
        print(f"  Exit code : {result.returncode}")
        print(f"\n  ── Raw stdout ──────────────────────────────────")
        print(result.stdout or "  (empty)")
        if result.stderr.strip():
            print(f"\n  ── Raw stderr ──────────────────────────────────")
            print(result.stderr)
        ips = list({m.group(1) for m in ip_re.finditer(output)})
        print(f"\n  ── Parsed IPs ({len(ips)}) ─────────────────────────")
        if ips:
            for ip in sorted(ips):
                print(f"    {ip}")
        else:
            print("  (none – check output above for issues)")
            print("\n  Hints:")
            print("    • Try: redis2github test-bwcli --sudo")
            print("    • Try: redis2github test-bwcli --container <name>")
            print("    • Manually run 'bwcli bans' or 'sudo bwcli bans' and check output")
            print()
            print("  If the daemon logs 'sudo: a password is required', add a")
            print("  passwordless sudoers rule (run once on the server):")
            print(f"    echo \"$(whoami) ALL=(ALL) NOPASSWD: $(which bwcli 2>/dev/null || echo /usr/bin/bwcli)\" \\")
            print( "        | sudo tee /etc/sudoers.d/redis2github-bwcli")
            print( "    sudo chmod 440 /etc/sudoers.d/redis2github-bwcli")
    except FileNotFoundError:
        print("  ✗ bwcli not found in PATH")
        print("  Try --container <docker-name> or install BunkerWeb CLI")
    except subprocess.TimeoutExpired:
        print("  ✗ bwcli bans timed out after 30s")


def cmd_list_keys(args, conf_mgr: ConfigManager):
    """List Redis keys."""
    cfg = conf_mgr.load()
    rm  = RedisManager(cfg, conf_mgr)
    pattern = getattr(args, 'pattern', '*') or '*'
    print(f"\nFetching keys matching '{pattern}' …")
    try:
        keys = rm.list_keys(pattern)
        rm.connect()
        print(f"Server type: {rm.server_type.upper()}\n")
        if not keys:
            print("  (no keys found)")
        for k, t in keys:
            print(f"  {t:>8}  {k}")
        print(f"\n  Total: {len(keys)} key(s)")
    except Exception as e:
        print(f"Error: {e}")


def cmd_list_jobs(args, conf_mgr: ConfigManager):
    """List configured sync jobs."""
    cfg  = conf_mgr.load()
    jobs = cfg.get("jobs", [])
    if not jobs:
        print("No jobs configured.  Run: redis2github add-job")
        return
    print(f"\n  {'ID':<10} {'REDIS KEY':<30} {'GITHUB FILE':<35} {'INTERVAL':>10}  STATUS")
    print(f"  {'─'*10} {'─'*30} {'─'*35} {'─'*10}  {'─'*8}")
    for j in jobs:
        s    = "enabled" if j.get("enabled", True) else "DISABLED"
        mode = j.get("source_mode", "value")
        ms   = f" min={j['min_score']}" if mode == "key_names" and j.get("min_score") else ""
        print(f"  {j['id']:<10} {j['redis_key']:<30} {j['github_file']:<35} {str(j['interval'])+'s':>10}  {s}  [{mode}{ms}]")
    print()


def cmd_remove_job(args, conf_mgr: ConfigManager):
    """Remove a sync job."""
    cfg  = conf_mgr.load()
    jobs = cfg.get("jobs", [])
    if not jobs:
        print("No jobs to remove.")
        return
    job_strs = [f"{j['id']}: {j['redis_key']} → {j['github_file']}" for j in jobs]
    idx = _pick(job_strs, "Remove which job")
    job = jobs[idx]
    if _ask_yes(f"Really remove job '{job['id']}'?", False):
        cfg["jobs"].pop(idx)
        conf_mgr.save(cfg)
        print(f"  ✓ Job '{job['id']}' removed")


def cmd_edit_job(args, conf_mgr: ConfigManager):
    """Edit an existing sync job interactively."""
    cfg  = conf_mgr.load()
    jobs = cfg.get("jobs", [])
    if not jobs:
        print("No jobs configured.  Run: redis2github add-job")
        return
    job_strs = [f"{j['id']}: {j['redis_key']} → {j['github_file']}  every {j['interval']}s" for j in jobs]
    idx = _pick(job_strs, "Edit which job")
    job = jobs[idx]

    print(f"\n── Edit job '{job['id']}' ──")
    print("  Press Enter to keep the current value.\n")

    # Redis key
    print(f"  Current Redis key: {job['redis_key']}")
    rm = RedisManager(cfg, conf_mgr)
    try:
        keys = rm.list_keys()
    except Exception:
        keys = []

    if keys:
        key_strs = ["[ Keep current ]"] + [f"{k}  [{t}]" for k, t in keys]
        kidx = _pick(key_strs, f"Redis key (current: {job['redis_key']})")
        if kidx > 0:
            job["redis_key"] = keys[kidx - 1][0]
    else:
        new_key = _ask("Redis key", job["redis_key"])
        while not new_key.strip():
            print("  Key name cannot be empty.")
            new_key = _ask("Redis key", job["redis_key"])
        job["redis_key"] = new_key

    # GitHub file
    token = conf_mgr.get_github_token(cfg)
    repo  = cfg["github"].get("repo")
    if token and repo:
        try:
            gh    = GitHubManager(token, repo)
            items = gh.list_repo_files()
            files = [i["path"] for i in items if isinstance(i, dict) and i.get("type") == "file"]
            options = ["[ Keep current ]", "[ Enter manually ]"] + files
            print(f"\n  Current GitHub file: {job['github_file']}")
            fidx = _pick(options, "GitHub file")
            if fidx == 1:
                job["github_file"] = _ask("New file path in repo", job["github_file"])
            elif fidx > 1:
                job["github_file"] = files[fidx - 2]
        except Exception as e:
            print(f"  Could not list repo files: {e}")
            new_file = _ask("GitHub file path", job["github_file"])
            if new_file:
                job["github_file"] = new_file
    else:
        new_file = _ask("GitHub file path", job["github_file"])
        if new_file:
            job["github_file"] = new_file

    # Interval
    new_interval = _ask("Sync interval (seconds)", str(job["interval"]))
    try:
        job["interval"] = int(new_interval)
    except ValueError:
        pass

    # Source mode
    current_mode = job.get("source_mode", "value")
    print(f"\n  Source mode (current: {current_mode})")
    print("    1. value     – read the value of a single Redis key")
    print("    2. key_names – scan keys matching a glob pattern, extract IPs from key names")
    print("    3. bwcli     – read active bans from BunkerWeb (bwcli bans + Redis merge)")
    src_raw = _ask("Source mode (1=value / 2=key_names / 3=bwcli / Enter=keep)", "")
    if src_raw.strip() in ("1", "value"):
        job["source_mode"] = "value"
        job["min_score"] = 0
    elif src_raw.strip() in ("2", "key_names"):
        job["source_mode"] = "key_names"
        ms_raw = _ask("Minimum total hit count per IP (0 = all)", str(job.get("min_score", 0)))
        try:
            job["min_score"] = int(ms_raw)
        except ValueError:
            pass
    elif src_raw.strip() in ("3", "bwcli"):
        job["source_mode"] = "bwcli"
        job["bwcli_container"] = _ask("Docker container name (empty = bwcli in PATH)", job.get("bwcli_container") or "")
        if not job["bwcli_container"]:
            job["bwcli_sudo"] = _ask_yes("Run bwcli with sudo?", bool(job.get("bwcli_sudo", False)))
        try:
            job["bwcli_retries"] = int(_ask("Retries if 0 IPs returned", str(job.get("bwcli_retries", 5))))
        except ValueError:
            pass
        try:
            job["bwcli_retry_delay"] = int(_ask("Seconds between retries", str(job.get("bwcli_retry_delay", 5))))
        except ValueError:
            pass
    # else keep current

    # Enable/disable
    job["enabled"] = _ask_yes("Job enabled?", job.get("enabled", True))

    cfg["jobs"][idx] = job
    conf_mgr.save(cfg)
    print(f"\n  ✓ Job '{job['id']}' updated: '{job['redis_key']}' → '{job['github_file']}' every {job['interval']}s  [{job.get('source_mode','value')}]")


def cmd_run_job_now(args, conf_mgr: ConfigManager):
    """Run a specific sync job once immediately."""
    cfg  = conf_mgr.load()
    jobs = cfg.get("jobs", [])
    if not jobs:
        print("No jobs configured.  Run: redis2github add-job")
        return

    job_id = getattr(args, "job_id", None)
    if job_id:
        job = next((j for j in jobs if j["id"] == job_id), None)
        if not job:
            print(f"Job '{job_id}' not found.  Available: {', '.join(j['id'] for j in jobs)}")
            return
    else:
        job_strs = [f"{j['id']}: {j['redis_key']} → {j['github_file']}" for j in jobs]
        idx = _pick(job_strs, "Run which job")
        job = jobs[idx]

    engine = SyncEngine(cfg, conf_mgr)
    print(f"  Running job '{job['id']}' …")
    try:
        count = engine.run_job(job)
        print(f"  ✓ Job '{job['id']}': {count} IP(s) pushed")
    except Exception as e:
        print(f"  ✗ Job '{job['id']}': {e}")


def cmd_update(args, conf_mgr: ConfigManager):
    """Download and install an updated version of the script."""
    url = getattr(args, "url", None) or ""
    install_py = Path("/usr/local/lib/redis2github.py")

    if not url:
        print("  Provide a download URL with --url")
        print("  Example: redis2github update --url https://example.com/redis2github.py")
        return

    print(f"  Downloading from {url} …")
    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        new_content = resp.text

        if "def main" not in new_content or "redis2github" not in new_content:
            print("  ✗ Downloaded file does not look like a valid redis2github script.")
            return

        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as tmp:
            tmp.write(new_content)
            tmp_path = tmp.name

        result = subprocess.run(
            ["sudo", "cp", tmp_path, str(install_py)],
            capture_output=True, text=True,
        )
        Path(tmp_path).unlink(missing_ok=True)

        if result.returncode != 0:
            print(f"  ✗ sudo cp failed: {result.stderr.strip()}")
            return

        subprocess.run(["sudo", "chmod", "644", str(install_py)], check=False)
        print("  ✓ redis2github updated successfully!")
        print("  If the daemon is running, restart it: redis2github stop && redis2github start")
    except Exception as e:
        print(f"  ✗ Update failed: {e}")


def cmd_logs(args, conf_mgr: ConfigManager):
    """Show recent log entries, optionally following live output."""
    lines  = getattr(args, 'lines', 50) or 50
    follow = getattr(args, 'follow', False)
    if not LOG_FILE.exists():
        print("No log file found yet.")
        return
    all_lines = LOG_FILE.read_text().splitlines()
    for line in all_lines[-lines:]:
        print(line)
    if follow:
        print(f"--- following {LOG_FILE} (Ctrl+C to stop) ---", flush=True)
        try:
            with open(LOG_FILE) as fh:
                fh.seek(0, 2)   # jump to end
                while True:
                    line = fh.readline()
                    if line:
                        print(line, end="", flush=True)
                    else:
                        time.sleep(0.3)
        except KeyboardInterrupt:
            pass


def cmd_config(args, conf_mgr: ConfigManager):
    """Show current config (with secrets masked)."""
    cfg = conf_mgr.load()
    # Mask secrets
    import copy
    display = copy.deepcopy(cfg)
    if display["github"].get("token"):
        display["github"]["token"] = "***encrypted***"
    if display["redis"].get("password"):
        display["redis"]["password"] = "***encrypted***"
    s = display["redis"]["sentinel"]
    for k in ("sentinel_password", "redis_password"):
        if s.get(k):
            s[k] = "***encrypted***"
    print(json.dumps(display, indent=2))


def cmd_install_service(args, conf_mgr: ConfigManager):
    """Install a systemd user service for auto-start on login."""
    SYSTEMD_DIR.mkdir(parents=True, exist_ok=True)
    exe = sys.executable
    script = Path(__file__).resolve()

    # Determine the real username (needed when this is run via sudo)
    import getpass
    real_user = (
        os.environ.get("SUDO_USER")
        or os.environ.get("USER")
        or getpass.getuser()
    )
    home_dir = str(_HOME)

    service_content = f"""[Unit]
Description=redis2github blacklist sync daemon
After=network.target
# Restart if network or Redis comes up later
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User={real_user}
Environment=HOME={home_dir}
ExecStart={exe} {script} start
# Always restart on crash or clean exit so the daemon survives reboots/failures
Restart=always
RestartSec=15
# Give jobs time to flush before kill
TimeoutStopSec=30

[Install]
WantedBy=default.target
"""
    SYSTEMD_SVC.write_text(service_content)
    print(f"Service file written to: {SYSTEMD_SVC}")
    print(f"Service will run as user: {real_user}")
    print("\nEnable and start with:")
    print("  systemctl --user daemon-reload")
    print(f"  systemctl --user enable {APP}.service")
    print(f"  systemctl --user start  {APP}.service")
    print("\nTo auto-start on boot even without login (required for server/reboot survival):")
    print(f"  sudo loginctl enable-linger {real_user}")

    if _ask_yes("\nEnable and start the service now?", True):
        try:
            subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
            subprocess.run(["systemctl", "--user", "enable", f"{APP}.service"], check=True)
            subprocess.run(["systemctl", "--user", "start",  f"{APP}.service"], check=True)
            print("  ✓ Service started")
        except subprocess.CalledProcessError as e:
            print(f"  ✗ systemctl error: {e}")
        except FileNotFoundError:
            print("  systemctl not found – is systemd running?")


def cmd_help():
    """Print full help / command reference."""
    print(textwrap.dedent(f"""
    ┌──────────────────────────────────────────────────────────────────┐
    │              redis2github v{VERSION} – command reference               │
    └──────────────────────────────────────────────────────────────────┘

    USAGE
        redis2github <command> [options]

    ─── Setup & configuration ────────────────────────────────────────────

      setup               Interactive wizard: configure Redis/Sentinel,
                          GitHub token, and first sync job.
                          Credentials are encrypted and stored at:
                          ~/.config/redis2github/config.json

      setup-analysis      Configure automatic IP blacklisting from reports.

      config              Show current configuration (secrets masked).

      add-job             Add a new sync job (Redis value, key-name scan, or
                          BunkerWeb bwcli bans) → GitHub.

      edit-job            Edit an existing job (key, file, interval, enable/disable).

      remove-job          Remove an existing sync job.

    ─── Running & syncing ───────────────────────────────────────────────

      start               Start the background scheduler daemon.
        --background      Fork to background (detach from terminal).

      stop                Stop the background daemon.

      status              Show daemon status, jobs, and analysis config.

      sync                Run all sync jobs once immediately.

      run-job [ID]        Run one specific job immediately (prompts if ID omitted).

      analyze             Run pattern analysis once immediately.

      update --url URL    Download and install an updated redis2github.py.

    ─── Inspection ──────────────────────────────────────────────────────

      list-keys [--pattern GLOB]
                          List all Redis keys (optionally filtered).

      list-jobs           List configured sync jobs.

      logs [--lines N]    Show last N log lines (default 50).

    ─── System ──────────────────────────────────────────────────────────

      install-service     Install a systemd user service for auto-start.

    ─── BunkerWeb (bwcli) sudo setup ────────────────────────────────────

      bwcli bans requires root.  The daemon runs without a terminal, so
      sudo CANNOT ask for a password interactively.  You MUST grant
      passwordless sudo for bwcli once:

        echo "$(whoami) ALL=(ALL) NOPASSWD: /usr/bin/bwcli" | \\
            sudo tee /etc/sudoers.d/redis2github-bwcli
        sudo chmod 440 /etc/sudoers.d/redis2github-bwcli

      Verify it works without a password prompt:
        sudo bwcli bans

      Expected log output after a successful sync:
        [INFO] [job:job1] bwcli returned 47 IPs (attempt 1)
        [INFO] [job:job1] 'spam-ips.txt': 19 existing + 28 new = 47 total
        [INFO] [job:job1] Committed 47 IPs → 'spam-ips.txt'

      If you see "sudo: a password is required" in the logs, the sudoers
      entry is missing or the path to bwcli is wrong.  Check with:
        which bwcli          # confirm the path (e.g. /usr/bin/bwcli)
        sudo -n bwcli bans   # should run silently, no password prompt

    ─── Sentinel / Valkey notes ─────────────────────────────────────────

      • Both Redis Sentinel and Valkey are fully supported.
        Valkey is detected automatically via server INFO.

      • For Sentinel with no password:  leave password fields blank.
      • For Redis with no auth:         leave password + username blank.
      • ACL users (Redis 6+):           set username + password.

      • Redis "key types" supported:
          set    – SADD/SMEMBERS      (best for blacklists)
          zset   – ZADD/ZRANGE        (scored IP lists)
          list   – LPUSH/LRANGE
          hash   – HSET/HKEYS         (field = IP)
          string – GET/SET            (newline-separated)

      • Report key formats (for pattern analysis):
          json_list – LIST of JSON objects  {{"ip":..., "endpoint":...}}
          hash      – HASH  field=ip|endpoint  value=count
          zset      – ZSET  member=ip|endpoint score=count
          list      – LIST  of "ip endpoint" lines or JSON
          string    – STRING of newline-separated entries

    ─── Suspicious patterns detected ────────────────────────────────────

      admin_panel      /wp-admin, /phpmyadmin, /cpanel, etc.
      php_probe        *.php, *.phtml, *.phar endpoints
      sensitive_file   /.env, /.git, /.htaccess, config.php
      path_traversal   ../  %2e%2e%2f  etc/passwd
      cms_probe        xmlrpc.php, wp-login.php, install.php
      webshell         c99, r57, wso.php, shell
      sql_injection    UNION SELECT, DROP TABLE, OR 1=1
      code_injection   base64_decode(, eval(base64
      info_disclosure  /actuator, .DS_Store, /debug
      auth_probe       /login, /signin, /authenticate
      lfi_probe        /etc/shadow, /etc/hosts
      xss_probe        <script, javascript:, onerror=

      An IP is blacklisted when it matches ≥ threshold (default 30)
      hits for the SAME pattern category.

    ─── Quick start ─────────────────────────────────────────────────────

      1.  redis2github setup            # configure credentials & first job
      2.  redis2github sync             # test: push IPs now
      3.  redis2github start            # start daemon (runs every 30 s)
      4.  redis2github status           # check everything is running
      5.  redis2github install-service  # optional: persist across reboots

    ─── Example: 10-minute sync interval ────────────────────────────────

      redis2github add-job
      # choose key, file, and enter interval: 600

    ─── Example: 30-second sync + 5-minute analysis ─────────────────────

      redis2github add-job          # interval 30
      redis2github setup-analysis   # interval 300 (5 min), threshold 30
      redis2github start

    Config stored at:  ~/.config/redis2github/
    Logs stored at:    ~/.config/redis2github/redis2github.log
    """))

# ══════════════════════════════════════════════════════════════════════════════
# Main entry point
# ══════════════════════════════════════════════════════════════════════════════
def main():
    if len(sys.argv) == 1:
        cmd_help()
        return

    parser = argparse.ArgumentParser(
        prog=APP,
        add_help=True,
        description="Sync Redis/Sentinel/Valkey IP-sets to GitHub for firewall blacklists.",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Debug logging")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("setup",            help="Interactive setup wizard")
    sub.add_parser("setup-analysis",   help="Configure pattern analysis")
    sub.add_parser("config",           help="Show config (secrets masked)")
    sub.add_parser("add-job",          help="Add a sync job")
    sub.add_parser("remove-job",       help="Remove a sync job")
    sub.add_parser("edit-job",         help="Edit an existing sync job")

    p_run = sub.add_parser("run-job",  help="Run a specific job once immediately")
    p_run.add_argument("job_id", nargs="?", default=None, help="Job ID (e.g. job1); prompts if omitted")

    p_upd = sub.add_parser("update",   help="Download and install an updated version")
    p_upd.add_argument("--url", required=False, default="", help="URL of updated redis2github.py")

    p_start = sub.add_parser("start",  help="Start background daemon")
    p_start.add_argument("--background", "-b", action="store_true", help="Detach to background")

    sub.add_parser("stop",             help="Stop background daemon")
    sub.add_parser("status",           help="Show status")
    sub.add_parser("sync",             help="Run all sync jobs now")
    sub.add_parser("analyze",          help="Run pattern analysis now")

    p_tbw = sub.add_parser("test-bwcli", help="Test bwcli bans and show raw output")
    p_tbw.add_argument("--container", default="", help="Docker container name")
    p_tbw.add_argument("--sudo", action="store_true", help="Run bwcli with sudo")

    p_keys = sub.add_parser("list-keys", help="List Redis keys")
    p_keys.add_argument("--pattern", default="*", help="Key glob pattern (default: *)")

    sub.add_parser("list-jobs",        help="List configured jobs")

    p_logs = sub.add_parser("logs",    help="Show recent logs")
    p_logs.add_argument("--lines", "-n", type=int, default=50, help="Number of lines")
    p_logs.add_argument("--follow", "-f", action="store_true", help="Follow log output live (like tail -f)")

    sub.add_parser("install-service",  help="Install systemd user service")

    args = parser.parse_args()
    _setup_logging(args.verbose)

    conf_mgr = ConfigManager()
    cmd = args.command

    dispatch = {
        "setup":           lambda: cmd_setup(args, conf_mgr),
        "setup-analysis":  lambda: cmd_setup_analysis(args, conf_mgr),
        "config":          lambda: cmd_config(args, conf_mgr),
        "add-job":         lambda: cmd_add_job(args, conf_mgr),
        "remove-job":      lambda: cmd_remove_job(args, conf_mgr),
        "edit-job":        lambda: cmd_edit_job(args, conf_mgr),
        "run-job":         lambda: cmd_run_job_now(args, conf_mgr),
        "update":          lambda: cmd_update(args, conf_mgr),
        "start":           lambda: cmd_start(args, conf_mgr),
        "stop":            lambda: cmd_stop(args, conf_mgr),
        "status":          lambda: cmd_status(args, conf_mgr),
        "sync":            lambda: cmd_sync_now(args, conf_mgr),
        "analyze":         lambda: cmd_analyze_now(args, conf_mgr),
        "test-bwcli":      lambda: cmd_test_bwcli(args, conf_mgr),
        "list-keys":       lambda: cmd_list_keys(args, conf_mgr),
        "list-jobs":       lambda: cmd_list_jobs(args, conf_mgr),
        "logs":            lambda: cmd_logs(args, conf_mgr),
        "install-service": lambda: cmd_install_service(args, conf_mgr),
    }

    fn = dispatch.get(cmd)
    if fn:
        fn()
    else:
        cmd_help()


if __name__ == "__main__":
    main()
