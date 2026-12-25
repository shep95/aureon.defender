"""Paths, settings and the event journal shared by engine, dashboard and studio."""
import json
import os
import threading
import time
import uuid
from pathlib import Path

VERSION = "0.7.0"
APP = "aureon.defender"


def _writable(p: Path) -> bool:
    try:
        p.mkdir(parents=True, exist_ok=True)
        t = p / f".w{os.getpid()}"
        t.write_text("x")
        t.unlink()
        return True
    except OSError:
        return False


def data_dir() -> Path:
    """Machine-wide state (engine). Falls back to per-user when not installed / not admin."""
    if os.environ.get("AUREON_DATA"):
        p = Path(os.environ["AUREON_DATA"])
        p.mkdir(parents=True, exist_ok=True)
        return p
    pd = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Aureon"
    if (pd / "inbox").exists():          # installed: the engine owns it; users read it (and drop requests in inbox/)
        return pd
    if _writable(pd):
        return pd
    lp = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Aureon"
    lp.mkdir(parents=True, exist_ok=True)
    return lp


def user_dir() -> Path:
    p = Path(os.environ.get("AUREON_USER") or Path(os.environ.get("APPDATA", Path.home())) / "Aureon")
    p.mkdir(parents=True, exist_ok=True)
    return p


DEFAULTS = {
    "realtime": True,
    "auto_quarantine": True,            # anything removed goes through the vault when it can't be wiped outright
    "auto_quarantine_suspicious": True, # suspicious + unsigned + not needed by hardware: removed silently (vault, then deleted)
    "auto_remove_autostart": True,      # a new autostart entry whose program is flagged is removed along with the program
    "hardware_adaptive": True,
    "network_guard": True,              # close risky/discovery ports on public networks, open wi-fi = public, leave fake twins
    "block_hidden_capture": True,       # require the capture border, turn off recall, stop unsigned invisible capturers
    "scheduled_scan": True,             # full scan every 3 days in the engine, quietly; findings go through autopilot
    "memory": True,                     # silent memory: deduplicated versions of documents, desktop, pictures (fold-memory)
    "memory_cap_percent": 15,           # never more than this share of the free disk
    "memory_max_gb": 50,
    "hardware_organs": True,            # the hardware organism: boot chambers, port treaties, sleep audit, hardware pain, silent currents
    "driver_audit": True,               # flag registered drivers that match LOLDrivers / known-bad hashes (reported, never removed)          # cadence and sweep size follow this machine's measured capacity
    "auto_wipe_confirmed": True,        # confirmed malware (known hash / Defender / ClamAV) is deleted at once, no undo
    "silent_mode": True,                # notify only when something was blocked or deleted, with the reason
    "trash_days": 30,
    "wipe_device_traces_days": 30,      # forget unplugged USB chargers/cables/drives/phones after this; 0 = keep                   # empty Recycle Bin / trash items older than this; 0 = never
    "use_defender_engine": True,
    "use_yara": True,
    "use_clamav": False,
    "canary": True,
    "canary_suspend_writer": True,      # ransomware tripwire: stop the unsigned program encrypting files and remove it
    "network_monitor": True,
    "persistence_monitor": True,
    "wifi_watch": True,
    "hid_guard": True,
    "hid_lock": True,                   # a new keyboard (usb or bluetooth) locks the screen until you confirm it is yours
    "dns_shield_hosts": False,          # opt-in: write URLhaus malware domains into hosts file
    "feeds_online": True,               # fetch free abuse.ch feeds when online (no user data sent)
    "daily_report": True,
    "radar": True,                      # hidden-software radar sweep every 30 min
    "device_history": True,             # log every device connect/disconnect (local only, clearable)
    "sentry": True,                     # watch mic / camera / hidden screen capture
    "asset_registry": True,             # roll-call of your devices, present and past
    "hide_from_capture": False,         # hide the aureon window from screen recording
    "device_history_days": 365,
    "defender_relay": True,             # show Microsoft Defender's detections as Aureon alerts
    "block_trackers": False,            # opt-in: noah.shield's tracker list blocked system-wide via hosts
    "clipboard_guard": True,            # warn when a key / card / seed phrase sits on the clipboard
    "clipboard_clear_seconds": 60,
    "leak_audit": True,
    "abusech_key": "",                  # free Auth-Key from https://auth.abuse.ch/ (MalwareBazaar, URLhaus, ThreatFox)
    "node_report_url": "",              # the Aureon Node's report on this network, e.g. http://192.168.1.20:8765/report.json
    "node_key": "",                     # optional key shared with the Node: its reports must then be signed with it
    "scan_removable": True,
    "auto_clean_downloads": True,       # strip metadata, hidden branches and content credentials from new media (downloads, pictures, desktop, videos, music)
    "auto_clean_mode": "replace",       # "replace": clean the file itself, original kept privately for clean_backup_days; "copy": add name.clean.ext
                                        #   and keep the untouched original privately for clean_backup_days
    "clean_backup_days": 7,
    "scrub_download_source": True,      # drop the site/page URL Windows records on every download (keeps ZoneId)
    "bt_limit": 4,
    "bt_allowed": ["audio", "input", "phone", "wearable"],             # scan USB drives / SD cards when they're plugged in
    "phone_watch": True,                # scan Android/iPhone automatically when plugged in (agent)
    "settings_rev": 50,                 # bumped when a default changes meaning; older files get the new defaults once
    "watch_folders": ["~/Downloads", "~/Desktop", "~/Pictures", "~/Videos", "~/Music", "%TEMP%",
                      "%APPDATA%/Microsoft/Windows/Start Menu/Programs/Startup"],
}


CHOICES = {"auto_clean_mode": ("copy", "replace")}
RANGES = {"wipe_device_traces_days": (0, 3650), "trash_days": (0, 3650), "clean_backup_days": (1, 90), "clipboard_clear_seconds": (5, 3600), "device_history_days": (1, 3650),
          "bt_limit": (0, 64), "memory_cap_percent": (1, 60), "memory_max_gb": (1, 4096)}


SECRET_KEYS = ("abusech_key", "node_key")      # never sent to the dashboard or the phone link, only "set" or ""


def _valid(k, v):
    if k == "node_report_url":
        return v == "" or (len(v) < 300 and v.startswith(("http://", "https://")))
    if k in ("abusech_key", "node_key"):
        return len(v) < 300
    if k in CHOICES:
        return v in CHOICES[k]
    if k in RANGES:
        lo, hi = RANGES[k]
        return lo <= v <= hi
    return True


class Settings:
    def __init__(self, path: Path = None):
        self.path = path or (data_dir() / "settings.json")
        self._lock = threading.Lock()

    def load(self) -> dict:
        try:
            cur = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cur = {}
        if cur.get("settings_rev", 0) < 50:         # 0.5.1: cleaning and wider watch folders became automatic
            for k in ("auto_clean_downloads", "auto_clean_mode", "watch_folders", "hid_lock", "canary_suspend_writer", "settings_rev"):
                cur.pop(k, None)
        return {**DEFAULTS, **{k: v for k, v in cur.items() if k in DEFAULTS}}

    def save(self, changes: dict) -> dict:
        with self._lock:
            cur = self.load()
            for k, v in changes.items():
                if k in DEFAULTS and type(v) is type(DEFAULTS[k]) and _valid(k, v):
                    cur[k] = v
            # a reader never sees half a file (and silently falls back to defaults)
            if not atomic_write(self.path, json.dumps(cur, indent=1)):
                raise OSError("the settings file is busy; nothing was changed, try again")
            return cur


def load_json(path, default=None):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else default
    except (OSError, ValueError):
        return default


def atomic_write(path: Path, text: str, tries=20):
    """Write then swap in. On Windows a reader holding the file makes os.replace fail; retry instead of crashing."""
    path = Path(path)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    for i in range(tries):
        try:
            os.replace(tmp, path)
            return True
        except PermissionError:
            time.sleep(0.05 * (i + 1))
    tmp.unlink(missing_ok=True)
    return False


def log(msg, name="aureon.log"):
    """Small diagnostic log next to the data (install steps, engine start, crashes). Never raises."""
    try:
        p = data_dir() / name
        if p.exists() and p.stat().st_size > 1_000_000:
            p.replace(p.with_suffix(".old.log"))
        with open(p, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + f"[{os.getpid()}] {msg}\n")
    except Exception:
        pass


def expand(p: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(p)))


def is_system() -> bool:
    return os.environ.get("USERNAME", "").upper() in ("SYSTEM", f"{os.environ.get('COMPUTERNAME', '').upper()}$") \
        or os.environ.get("AUREON_ALL_USERS") == "1"


def user_profiles():
    root = Path(os.environ.get("SYSTEMDRIVE", "C:") + "\\Users")
    skip = {"public", "default", "default user", "all users", "defaultapppool"}
    out = []
    try:
        entries = list(root.iterdir())
    except OSError:
        return out
    for p in entries:                       # one locked profile must not hide the others
        try:
            if p.name.lower() not in skip and p.is_dir() and (p / "AppData").exists():
                out.append(p)
        except OSError:
            continue
    return out


def expand_all(p: str):
    """Expand a per-user path for every real user when running as the SYSTEM engine, else for this user."""
    if not is_system():
        return [expand(p)]
    subs = {"~": "", "%USERPROFILE%": "", "%APPDATA%": "AppData/Roaming", "%LOCALAPPDATA%": "AppData/Local",
            "%TEMP%": "AppData/Local/Temp"}
    for tok, rel in subs.items():
        if p.upper().startswith(tok.upper()):
            rest = p[len(tok):].lstrip("/\\")
            out = [prof / rel / rest if rel else prof / rest for prof in user_profiles()]
            if tok == "%TEMP%":
                out.append(Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "Temp")
            return out
    return [expand(p)]


SEV = {"info": 0, "low": 1, "medium": 2, "high": 3}


class Journal:
    """Append-only JSONL event log, rotated at 5 MB."""

    _locks = {}                      # one lock per file: the engine and the window in one process share the journal
    _locks_guard = threading.Lock()

    def __init__(self, path: Path = None):
        self.path = path or (data_dir() / "events.jsonl")
        with Journal._locks_guard:
            self._lock = Journal._locks.setdefault(os.path.abspath(self.path), threading.Lock())
        self.listeners = []

    def add(self, severity, kind, title, detail="", **extra):
        ev = {"id": uuid.uuid4().hex[:12], "t": time.time(), "severity": severity, "kind": kind,
              "title": title, "detail": detail, **extra}
        with self._lock:
            if self.path.exists() and self.path.stat().st_size > 5_000_000:
                self.path.replace(self.path.with_suffix(".1.jsonl"))
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev) + "\n")
        for cb in list(self.listeners):
            try:
                cb(ev)
            except Exception:
                pass
        return ev

    def _tail(self, size_hint=2_000_000):
        """Events newest first, from only the tail (~2 MB covers 5000 events): the dashboard polls this, so a full
        5 MB read each time was wasted disk I/O and CPU."""
        if not self.path.exists():
            return
        with open(self.path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - size_hint))
            raw = f.read()
        if size > size_hint:
            raw = raw.split(b"\n", 1)[-1]               # drop the partial first line
        for line in reversed(raw.decode("utf-8", errors="ignore").splitlines()[-5000:]):
            try:
                yield json.loads(line)
            except ValueError:
                continue

    def recent(self, n=200, min_sev="info"):
        out = []
        for e in self._tail():
            if SEV.get(e.get("severity"), 0) >= SEV[min_sev]:
                out.append(e)
                if len(out) >= n:
                    break
        return out

    def since(self, t, limit=5000):
        """Every event newer than time t, oldest first. Followers use this instead of a fixed count, so a burst
        of hundreds of events in a few seconds can't push one (a ransomware alert) out of view."""
        out = []
        for size in (64_000, 2_000_000):                # most polls only need the last few lines
            out = []
            for e in self._tail(size):
                if e.get("t", 0) <= t:
                    return out[::-1]
                out.append(e)
                if len(out) >= limit:
                    return out[::-1]
            if not self.path.exists() or self.path.stat().st_size <= size:
                break
        return out[::-1]
