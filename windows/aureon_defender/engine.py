"""The 24/7 engine. Runs as SYSTEM via a scheduled task (installed) or as the current user (portable mode).

Everything here works offline. Online-only steps (feed refresh, Defender signature update) are skipped
silently when there is no connection and retried later.
"""
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import feeds as feedmod
from .core import SECRET_KEYS, VERSION, Journal, Settings, atomic_write, data_dir, load_json
from .governor import Governor, child_flags, lower_own_priority
from .monitors import NOWIN, Canary, FolderWatch, NetWatch, Persistence, vitals
from .quarantine import ProtectedPath, Vault
from .scanner import Reputation, Scanner, mpcmdrun

ROOT = Path(__file__).resolve().parent.parent.parent      # repo root (dev) - holds the `aureon` package
if (ROOT / "aureon").exists() and str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def defender_status():
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                              "Get-MpComputerStatus | Select AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,"
                              "AntivirusSignatureAge,AntivirusSignatureVersion,IsTamperProtected,QuickScanAge | ConvertTo-Json"],
                             capture_output=True, text=True, timeout=30, creationflags=child_flags()).stdout
        return json.loads(out) if out.strip() else {}
    except Exception:
        return {}


def summarize(events):
    """Deterministic plain-English digest (no AI): counts by kind, then the most recent high/medium titles."""
    if not events:
        return "Nothing needed your attention."
    from collections import Counter
    sev = Counter(e.get("severity") for e in events)
    kinds = Counter(e.get("kind") for e in events if e.get("severity") in ("high", "medium"))
    lines = []
    if kinds:
        lines.append("Alerts by area: " + ", ".join(f"{k} {n}" for k, n in kinds.most_common()))
    top = [e for e in events if e.get("severity") == "high"][:10] + [e for e in events if e.get("severity") == "medium"][:10]
    seen = set()
    for e in top:
        t = e.get("title", "")
        if t in seen:
            continue
        seen.add(t)
        lines.append(f"- [{e.get('severity')}] {t}")
    if not sev.get("high") and not sev.get("medium"):
        lines.append("Only routine information was recorded.")
    return "\n".join(lines)


# Folders whose new photos, videos, songs and documents are cleaned of metadata and hidden branches on arrival.
CLEAN_DIRS = {"downloads", "pictures", "desktop", "camera roll", "screenshots", "videos", "music"}

REMEMBER_AFTER = 600        # checks this slow keep their next run across restarts (a restart doesn't redo them all)
STALL_AFTER = 900           # a slow check still running after this long is set aside so the other checks carry on
BACK_ONLINE_AFTER = 300     # an outage this long is worth one journal line, and a catch-up when the link returns


class Engine:
    def __init__(self, journal=None, settings=None):
        self.settings_store = settings or Settings()
        self.s = self.settings_store.load()
        self.j = journal or Journal()
        self.rep = Reputation()
        self.scanner = Scanner(self.s, self.rep)
        self.vault = Vault()
        self.feeds = feedmod.Feeds()
        self.stop = threading.Event()
        self.state = {"version": VERSION, "started": time.time(), "online": None, "defender": {},
                      "vitals": {}, "counts": {"scanned": 0, "quarantined": 0, "alerts": 0}, "modules": {}}
        self.watch = FolderWatch(self.s["watch_folders"], self._queue_file)
        self._rt_queue = queue.Queue(maxsize=2000)    # settled new files wait here for the real-time scan worker
        self._rt_thread = None
        self.persist = Persistence()
        self.net = NetWatch(bad_ips=self.feeds.bad_ips)
        self.canary = Canary(on_hit=self.on_canary)
        self.hid_trusted = None
        self.tasks = [  # (name, seconds, fn, setting)
            ("realtime", 2, self.t_realtime, "realtime"),
            ("canary", 5, self.t_canary, "canary"),
            ("hid", 2, self.t_hid, "hid_guard"),
            ("network", 15, self.t_network, "network_monitor"),
            ("vitals", 10, self.t_vitals, None),
            ("wifi", 60, self.t_wifi, "wifi_watch"),
            ("persistence", 300, self.t_persistence, "persistence_monitor"),
            ("defender", 600, self.t_defender, None),
            ("inbox", 2, self.t_inbox, None),
            ("posture", 3600, self.t_posture, None),
            ("feeds", 6 * 3600, self.t_feeds, "feeds_online"),
            ("report", 24 * 3600, self.t_report, "daily_report"),
            ("radar", 1800, self.t_radar, "radar"),
            ("devices_live", 3, self.t_devices_live, "device_history"),
            ("devices", 6 * 3600, self.t_devices, None),
            ("defender_relay", 60, self.t_defender_relay, "defender_relay"),
            ("leaks", 6 * 3600, self.t_leaks, "leak_audit"),
            ("hosts", 600, self.t_hosts, None),
            ("sentry", 45, self.t_sentry, "sentry"),
            ("assets", 600, self.t_assets, "asset_registry"),
            ("integrity", 300, self.t_integrity, None),
            ("backups", 6 * 3600, self.purge_clean_backups, None),
            ("trash", 6 * 3600, self.t_trash, None),
            ("device_traces", 12 * 3600, self.t_device_traces, None),
            ("drain", 60, self.t_drain, None),
            ("drivers", 12 * 3600, self.t_drivers, "driver_audit"),
            ("full_scan", 600, self.t_full_scan, "scheduled_scan"),
            ("netguard", 60, self.t_netguard, "network_guard"),
            ("link", 60, self.t_link, None),
            ("node", 60, self.t_node, None),
            ("organs_fast", 3, self.t_organs_fast, "hardware_organs"),
            ("organs", 60, self.t_organs, "hardware_organs"),
            ("organs_deep", 1800, self.t_organs_deep, "hardware_organs"),
            ("firmware", 6 * 3600, self.t_firmware, "hardware_organs"),
            ("organs_lab", 24 * 3600, self.t_organs_lab, "hardware_organs"),
        ]
        self.next = {name: 0 for name, *_ in self.tasks}
        self.errors = {}                 # module name -> last error text (shown in the dashboard)
        self.alerted = {}                # alert key -> time last raised (dedupe memory, kept across restarts)
        self._load_schedule()
        self.hw = self._hardware_profile()
        self.gov = Governor(scale=self.hw.get("interval_scale", 1.0) if self.s.get("hardware_adaptive", True) else 1.0)
        self.state["hardware_profile"] = self.hw
        self._removable_lock = threading.Lock()
        self._scan_queue = []
        self._scan_lock = threading.Lock()
        self._scan_thread = None
        from .scan_jobs import ScanJobs
        self.jobs = ScanJobs()
        self._scan_requests = []

    @staticmethod
    def _hardware_profile():
        try:
            from .hwguard import WIN, profile, registered_drivers
            p = dict(profile())
            p["guarded_drivers"] = len(registered_drivers()) if WIN else None
            return p
        except Exception as ex:                      # never let a hardware probe stop protection starting
            return {"tier": "standard", "interval_scale": 1.0, "sweep_files": 5000, "error": str(ex)}

    # ---------------- reactions ----------------
    def alert_once(self, key, e, cool=0):
        last = self.alerted.get(key, 0)
        if cool and time.time() - last < cool:
            return
        if not cool and key in self.alerted:
            return
        if len(self.alerted) > 5000:                    # bounded memory for a process that runs for months
            for k, _ in sorted(self.alerted.items(), key=lambda kv: kv[1])[:1000]:
                self.alerted.pop(k, None)
        self.alerted[key] = time.time()
        self.emit(e)

    def emit(self, e):
        if not e:
            return
        if e["severity"] in ("medium", "high"):
            self.state["counts"]["alerts"] += 1
        self.j.add(**e)

    def download_cleanup_enabled(self, path):
        from .core import load_json
        # A user preference can only request clean copies of that user's downloads.
        # It grants no machine-wide access and never supplies a command or output path.
        policy = self._cleanup_policy(path)
        if type(policy.get("enabled")) is bool:
            return policy["enabled"]
        return bool(self.s.get("auto_clean_downloads"))

    def _cleanup_policy(self, path):
        from .core import load_json
        for folder in Path(path).parents:
            if folder.name.lower() in CLEAN_DIRS:
                return load_json(folder.parent / "AppData/Roaming/Aureon/cleanup-policy.json", {}) or {}
        return {}

    def on_file(self, path):
        r = self.scanner.scan(path)
        self.state["counts"]["scanned"] += 1
        in_downloads = any(p.name.lower() == "downloads" for p in path.parents)
        if in_downloads and r["verdict"] != "skipped" and self.s.get("scrub_download_source", True):
            from .media_strip import scrub_zone_identifier
            scrub_zone_identifier(path)
        # Only clean after the original's scan. Never auto-clean a flagged file.
        in_clean = any(p.name.lower() in CLEAN_DIRS for p in path.parents)
        if r["verdict"] == "clean" and in_clean and self.download_cleanup_enabled(path):
            self.auto_clean(path)

        if r["verdict"] in ("malicious", "suspicious"):
            return self.react(path, r)
        return None

    def react(self, path, r):
        """Autopilot: remove what was found unless the hardware needs it. Silent; one journal line says why."""
        from .hwguard import decide
        from .quarantine import wipe
        from .scanner import authenticode
        why = "; ".join(r["reasons"])
        if r["verdict"] == "suspicious" and not self.s.get("auto_quarantine_suspicious", True):
            return {"severity": "medium", "kind": "suspicious", "title": f"suspicious file: {path.name}",
                    "detail": why, "path": str(path), "sha256": r.get("sha256"), "score": r["score"]}
        def signature(p):
            try:
                return authenticode(Path(p)) if r["verdict"] == "suspicious" else None
            except Exception:                           # no signature tool here: treat as unsigned
                return None
        d = decide(r, path, signature=signature)
        if d["action"] == "keep":
            return {"severity": "high" if r["verdict"] == "malicious" else "medium", "kind": "threat" if r["verdict"] == "malicious" else "suspicious",
                    "title": f"{'possible threat' if r['verdict'] == 'malicious' else 'suspicious file'} kept: {path.name}",
                    "detail": f"{why}. {d['why']}.", "path": str(path), "sha256": r.get("sha256")}
        if d["action"] == "wipe" and self.s.get("auto_wipe_confirmed", True):
            try:
                w = wipe(path, r)
                self.state["counts"]["quarantined"] += 1
                later = w["removal"] != "removed"
                return {"severity": "high", "kind": "threat", "blocked": True, "title": f"removed {path.name}",
                        "detail": f"why: {why}." + (" it was in use, so it was moved aside and will be gone after the"
                                                    " next restart." if later else " it was permanently deleted."),
                        "path": str(path), "sha256": w["sha256"]}
            except ProtectedPath as ex:
                return {"severity": "high", "kind": "threat", "title": f"possible threat in a windows system file: {path.name}",
                        "detail": f"{why}. left in place so windows keeps working: {ex}", "path": str(path)}
            except (OSError, ValueError):
                pass                                    # fall back to the vault below
        if self.s["auto_quarantine"]:
            try:
                m = self.vault.put(path, r)
                self.state["counts"]["quarantined"] += 1
                later = m.get("removal", "removed") != "removed"
                days = self.s.get("trash_days", 30)
                return {"severity": "high" if r["verdict"] == "malicious" else "medium", "kind": "threat", "blocked": True,
                        "title": f"removed {path.name} (quarantined)",
                        "detail": f"why: {why} ({d['why']}). a scrambled copy that cannot run is held in the vault for {days} days, then deleted."
                                  + (" it was in use, so it finishes leaving at the next restart." if later else ""),
                        "path": str(path), "quarantine_id": m["id"], "sha256": r.get("sha256")}
            except ProtectedPath as ex:
                return {"severity": "high", "kind": "threat", "title": f"threat in a windows system file: {path.name}",
                        "detail": f"{why}. not moved automatically: {ex}", "path": str(path)}
            except (OSError, ValueError) as ex:
                return {"severity": "high", "kind": "threat", "title": f"threat found but could not be removed: {path.name}",
                        "detail": f"{why} ({ex})", "path": str(path)}
        return {"severity": "high", "kind": "threat", "title": f"threat found: {path.name}", "detail": why, "path": str(path)}

    def _downloads_root(self, path):
        return next((p for p in path.parents if p.name.lower() in CLEAN_DIRS), None)

    def auto_clean(self, path):
        from .clean import REENCODE, SUPPORTED, clean_file
        ext = path.suffix.lower()
        if ext not in SUPPORTED or ".clean" in path.stem:
            return
        mode = self._cleanup_policy(path).get("mode")
        if mode not in ("copy", "replace"):
            mode = self.s.get("auto_clean_mode", "copy")
        try:
            if mode == "replace" and ext not in REENCODE:
                backup = self._backup_original(path)
                res = clean_file(path, in_place=True)
                try:                               # the cleaned file is new content: don't rescan/clean it again
                    st = path.stat()
                    self.watch.seen[str(path)] = (st.st_size, st.st_mtime)
                except (OSError, AttributeError):
                    pass
                self.j.add("info", "clean", f"hidden details removed: {path.name}",
                           "removed: " + (", ".join(res["removed"]) or "nothing we know to look for") +
                           f". the untouched original is kept privately for {self.s.get('clean_backup_days', 7)} days: {backup}")
            else:
                res = clean_file(path, in_place=False)
                self.j.add("info", "clean", f"Metadata copy created: {path.name}",
                           "Original retained; selected fields only. Output: " + res["written"] + ". Removed: " +
                           (", ".join(res["removed"]) or "no targeted fields found"))
        except Exception as ex:
            self.j.add("low", "clean", f"couldn't clean {path.name}", str(ex).lower())

    def _backup_original(self, path):
        """Copy the original into the owner's own profile (never machine-wide data), expiring after N days."""
        import shutil
        root = self._downloads_root(path)
        base = (root.parent if root else Path.home()) / "AppData" / "Local" / "Aureon" / "originals"
        base.mkdir(parents=True, exist_ok=True)
        dst = base / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.urandom(3).hex()}-{path.name}"
        shutil.copy2(path, dst)
        os.utime(dst)                       # expiry counts from now, not the server's file date
        return dst

    def purge_clean_backups(self):
        days = self.s.get("clean_backup_days", 7)
        cut = time.time() - days * 86400
        from .core import expand_all
        for base in expand_all("%LOCALAPPDATA%/Aureon/originals"):
            try:
                for f in base.iterdir():
                    try:
                        if f.is_file() and f.stat().st_mtime < cut:
                            f.unlink()
                    except OSError:
                        continue
            except OSError:
                continue

    def t_trash(self):
        """Empty trash items older than trash_days, and Aureon's own quarantine copies past that age."""
        from .trash import purge_all
        days = self.s.get("trash_days", 30)
        if not days:
            return {"_module_status": "off"}
        res = purge_all(days)
        self.vault.purge_older(days)
        n = sum(res.values())
        if n:
            self.j.add("info", "cleanup", f"emptied {n} old item{'s' if n != 1 else ''} from the trash",
                       f"they were deleted more than {days} days ago. restore points and file history are kept.")
        return None

    def t_drivers(self, drivers=None):
        """Hash every driver the OS registered; one in a known-vulnerable or malicious list is reported, not removed.

        A registered driver is in use by hardware, so deleting it could stop a device or the machine booting. The
        safe fix is the vendor's update, plus Windows' own vulnerable-driver blocklist (Protect this PC)."""
        from .hwguard import registered_drivers
        from .scanner import sha256
        found = 0
        for norm in sorted(drivers if drivers is not None else registered_drivers()):
            p = Path(norm)
            try:
                if not p.is_file():
                    continue
                state, row = self.rep.lookup(sha256(p))
            except OSError:
                continue
            if state == "bad":
                found += 1
                label = (row[1] if row and len(row) > 1 else "") or "known-bad driver"
                self.alert_once(f"driver:{norm}", {"severity": "high", "kind": "driver",
                                "title": f"{p.name} is a {'vulnerable' if 'vulnerable' in label.lower() else 'known-malicious'} driver in use",
                                "detail": f"{label} ({row[0] if row else 'reputation'}). kept because a device or windows loads it: removing it could "
                                          "stop that hardware. update it from the device maker, keep the vulnerable-driver blocklist on"
                                          + ("." if "vulnerable" in label.lower() else ", and run a microsoft defender offline scan."),
                                "path": str(p)}, cool=7 * 86400)
        self.state["drivers_flagged"] = found
        return None

    def t_drain(self):
        """Per-program CPU/disk use over 24 h (battery proxy). Window and voice checks run in the user's session
        (the dashboard), because this SYSTEM engine can't see the user's windows or settings."""
        from . import drain
        if not hasattr(self, "drain_meter"):
            self.drain_meter = drain.DrainMeter()
        self.drain_meter.tick()
        self.state["drain"] = {"top": self.drain_meter.top()[:15]}

    def t_device_traces(self):
        """Forget USB devices (chargers, cables, drives, phones) unplugged more than N days ago."""
        days = self.s.get("wipe_device_traces_days", 30)
        if not days or os.name != "nt":
            return {"_module_status": "off"}
        from .devices import prune
        from .devwipe import wipe_traces
        res = wipe_traces(days)
        prune(days=min(days, self.s.get("device_history_days", 365)))     # Aureon's own log follows the same rule
        if res["removed"]:
            self.j.add("info", "cleanup", f"forgot {res['removed']} unplugged usb device{'s' if res['removed'] != 1 else ''}",
                       f"windows' record of chargers, cables, drives and phones not connected for {days} days was removed.")
        return {"_module_status": "partial"} if res["failed"] else None

    def on_canary(self, e):
        """Ransomware tripwire fired: stop the unsigned heavy writer, then remove its program (unless hardware needs it)."""
        if not self.s["canary_suspend_writer"]:
            return
        import psutil
        from .hwguard import needed_by_hardware
        from .scanner import authenticode
        for pid, name, exe in e.get("writers", []):
            try:
                if not exe or pid == os.getpid() or authenticode(Path(exe)) == "Valid" or needed_by_hardware(exe):
                    continue
                proc = psutil.Process(pid)
                proc.suspend()
                proc.kill()
                try:
                    proc.wait(5)
                except Exception:
                    pass
                r = self.scanner.scan(exe)
                r["verdict"] = "malicious" if r["verdict"] == "malicious" else "suspicious"
                r["reasons"] = ["unsigned program encrypting or rewriting many files while the ransomware tripwire fired"] + r["reasons"]
                ev = self.react(Path(exe), r) or {}
                self.j.add("high", "ransomware", f"stopped {name} and removed it",
                           f"pid {pid} was writing over your files while the tripwire fired. " + ev.get("detail", ""))
                return
            except Exception:
                continue

    def remove_autostart(self, key, target):
        """Delete an autostart entry (Run key value, startup shortcut or scheduled task). Services are left alone."""
        import subprocess
        from .governor import child_flags
        if key.startswith("startup:"):
            Path(key[8:]).unlink(missing_ok=True)
            return True
        if key.startswith("task:"):
            r = subprocess.run(["schtasks", "/delete", "/tn", key[5:], "/f"], capture_output=True, timeout=30,
                               creationflags=child_flags())
            return r.returncode == 0
        if key.startswith(("HKLM\\", "HKU\\")):
            import winreg
            hive, rest = key.split("\\", 1)
            if hive == "HKU":
                rest = rest.split("\\", 1)[1]               # drop the label's sid; the path already starts with it
            sub, name = rest.rsplit("\\", 1)
            root = winreg.HKEY_LOCAL_MACHINE if hive == "HKLM" else winreg.HKEY_USERS
            with winreg.OpenKey(root, sub, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
            return True
        return False

    # ---------------- tasks ----------------
    def t_realtime(self):
        for e in self.watch.tick():
            self.emit(e)

    def _queue_file(self, path):
        """A new file settled: scan it on the real-time worker, so a burst of downloads never makes the ransomware
        tripwire or the keyboard guard wait. If the queue is full the file is scanned right here: none is dropped."""
        try:
            self._rt_queue.put_nowait(path)
        except queue.Full:
            return self.on_file(path)
        if self._rt_thread is None or not self._rt_thread.is_alive():
            self._rt_thread = threading.Thread(target=self._realtime_worker, name="aureon-realtime", daemon=True)
            self._rt_thread.start()
        return None

    def _realtime_worker(self):
        while not self.stop.is_set():
            try:
                path = self._rt_queue.get(timeout=30)
            except queue.Empty:
                return                                   # idle: the next file starts a fresh worker
            try:
                self.emit(self.on_file(path))
            except Exception as ex:                      # one unreadable file never stops real-time protection
                self.j.add("low", "realtime", f"couldn't scan {Path(path).name}", f"{ex.__class__.__name__}: {ex}")

    def t_canary(self):
        for e in self.canary.tick():
            self.emit(e)

    def t_hid(self):
        from .monitors import keyboards_fast
        now = keyboards_fast()
        if self.hid_trusted is None:
            self.hid_trusted = dict(now)
            return
        for ident, name in now.items():
            if ident not in self.hid_trusted:
                self.hid_trusted[ident] = name
                self.emit({"severity": "high" if self.s["hid_lock"] else "medium", "kind": "usb",
                           "title": f"New keyboard device connected: {name}",
                           "detail": "If you didn't just plug in a keyboard, unplug it: USB sticks can pretend to be keyboards and type commands.",
                           "lock": self.s["hid_lock"]})

    def t_network(self):
        for e in self.net.tick():
            self.emit(e)

    def t_vitals(self):
        self.state["vitals"] = vitals()

    def t_wifi(self):
        try:
            from aureon import rfwatch
        except ImportError:
            return
        base = rfwatch._load("wifi_baseline.json")
        nets = rfwatch.scan_wifi()
        if not base:
            rfwatch._save("wifi_baseline.json", rfwatch.wifi_learn(nets, {}))
            return
        for sev, ssid, detail in rfwatch.wifi_check(nets, base):
            self.alert_once(f"wifi:{ssid}:{detail}", {"severity": "high" if sev == "HIGH" else "medium", "kind": "wifi",
                            "title": f"WiFi impersonation risk: {ssid}", "detail": detail}, cool=24 * 3600)

    def t_persistence(self):
        from .hwguard import needed_by_hardware
        for e in self.persist.tick():
            t = e.get("target")
            if t:
                exe = t.strip('"').split('"')[0].split(" -")[0].split(" /")[0]
                if exe.lower().endswith((".exe", ".dll", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".lnk", ".hta")) and Path(exe).exists():
                    r = self.scanner.scan(exe)
                    if r["verdict"] != "clean":
                        e["severity"] = "high"
                        e["detail"] += f" | scanner: {r['verdict']} ({'; '.join(r['reasons'])})"
                        key = e.get("key") or ""
                        if self.s.get("auto_remove_autostart", True) and not key.startswith("service:") and not needed_by_hardware(exe):
                            gone = self.react(Path(exe), r) or {}
                            try:
                                unhooked = self.remove_autostart(key, t)
                            except Exception:
                                unhooked = False
                            if gone.get("blocked"):
                                e.update(blocked=True, title=f"removed a program that set itself to start automatically: {Path(exe).name}",
                                         detail=gone.get("detail", "") + (" its autostart entry was deleted too." if unhooked else ""))
            self.emit(e)

    def t_devices_live(self):
        from .devices import LiveDevices, is_tracker
        if not hasattr(self, "live_devices"):
            self.live_devices = LiveDevices()
        for e in self.live_devices.tick():
            loud = e["category"] in ("Storage", "Phone / media device", "Phone (Android)") or is_tracker(e["name"])
            sev = "medium" if is_tracker(e["name"]) else "low" if loud else "info"
            verb = "connected" if e["kind"] == "connected" else "disconnected"
            self.emit({"severity": sev, "kind": "device", "title": f"{e['name']} {verb}", "detail": f"{e['category']} · {e['id']}"})
            if e["kind"] == "connected":
                self.check_plugged(e)
            if e["kind"] == "connected" and e["category"] in ("Storage", "Phone / media device") and self.s.get("scan_removable", True):
                threading.Thread(target=self.scan_removable, daemon=True).start()

    def check_plugged(self, e):
        """A device was plugged in: say what it can do, loudly if it can type or see network traffic."""
        from .controls import bt_check, plugged_devices
        try:
            for dev in plugged_devices():
                if dev["level"] == "high" and dev["name"] not in self.state.setdefault("plugged_warned", []):
                    self.state["plugged_warned"].append(dev["name"])
                    self.emit({"severity": "high", "kind": "device", "title": f"{dev['name']} can do more than it looks like",
                               "detail": " ".join(dev["capabilities"].values())})
            if "Bluetooth" in e["category"]:
                from .devices import describe, present_ids
                names = sorted({describe(i)["name"] for i in present_ids() if i.upper().startswith(("BTHENUM\\", "BTHLE\\DEV_"))})
                for msg in bt_check(names, self.s.get("bt_limit", 4), self.s.get("bt_allowed", [])):
                    self.emit({"severity": "medium", "kind": "device", "title": "Bluetooth limit", "detail": msg})
        except Exception:
            pass

    def scan_removable(self):
        """A USB drive or SD card was plugged in: scan what's on it before anything gets opened (CIRCLean idea)."""
        import psutil
        time.sleep(3)                                   # let Windows mount it
        if not self._removable_lock.acquire(blocking=False):
            return                                      # another plug-in event is already scanning
        try:
            self._scan_removable(psutil)
        finally:
            self._removable_lock.release()

    def _scan_removable(self, psutil):
        parts = [p for p in psutil.disk_partitions(all=False) if "removable" in p.opts]
        present = {p.mountpoint for p in parts}
        # Forget drives that were unplugged, so the same letter is scanned again next time something is plugged in.
        seen = [m for m in self.state.get("removable_scanned", []) if m in present]
        self.state["removable_scanned"] = seen
        for part in parts:
            if part.mountpoint in seen:
                continue
            seen.append(part.mountpoint)
            root = Path(part.mountpoint)
            files = []
            cap = self.hw.get("sweep_files", 5000)
            for dirpath, dirs, names in os.walk(root):
                dirs[:] = [d for d in dirs if d not in ("System Volume Information", "$RECYCLE.BIN")]
                files += [Path(dirpath) / n for n in names]
                if len(files) >= cap:
                    break
            found = 0
            for f in files[:cap]:
                if self.stop.is_set():
                    return
                ev = self.on_file(f)
                if ev:
                    found += 1
                    self.emit(ev)
            self.emit({"severity": "medium" if found else "info", "kind": "device",
                       "title": f"Scanned the drive in {part.mountpoint}: {len(files[:cap])} files, {found} finding{'s' if found != 1 else ''}",
                       "detail": "Autorun is ignored; nothing on the drive was opened."})

    def t_devices(self):
        from .devices import prune, sweep
        before = {r["id"] for r in (self.state.get("trackers_seen") or [])}
        snap = sweep()
        prune(days=self.s["device_history_days"])
        self.state["devices"] = {"known": len(snap["devices"]), "present": len(snap["present"])}
        for r in snap["trackers"]:
            if r["id"] not in before:
                self.emit({"severity": "medium", "kind": "device", "title": f"Tracking tag in this PC's Bluetooth history: {r['name']}",
                           "detail": "Tile/AirTag-style tags can follow a person. If you don't own it, check who does."})
        self.state["trackers_seen"] = snap["trackers"]

    def t_defender_relay(self):
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                              "Get-MpThreatDetection | Select DetectionID,ThreatID,InitialDetectionTime,ActionSuccess,"
                              "@{n='R';e={$_.Resources -join '; '}},@{n='N';e={(Get-MpThreat -ThreatID $_.ThreatID).ThreatName}} | ConvertTo-Json -Compress"],
                             capture_output=True, text=True, timeout=60, creationflags=child_flags()).stdout
        rows = json.loads(out) if out.strip() else []
        rows = rows if isinstance(rows, list) else [rows]
        seen = set(self.state.get("defender_seen") or [])
        first = not seen and not self.state.get("defender_relay_primed")
        for r in rows:
            did = r.get("DetectionID")
            if not did or did in seen:
                continue
            seen.add(did)
            if first:
                continue                     # don't replay old detections on the first run
            name = r.get("N") or f"threat {r.get('ThreatID')}"
            self.emit({"severity": "high", "kind": "defender",
                       "title": f"{'Blocked' if r.get('ActionSuccess') else 'Found'} {name}",
                       "detail": f"Microsoft Defender engine · {(r.get('R') or '').replace('file:_', '')[:300]}"})
        self.state["defender_seen"] = sorted(seen)[-2000:]        # bounded: an engine runs for months
        self.state["defender_relay_primed"] = True

    def t_leaks(self):
        from .leaks import audit, security_products
        res = audit()
        prods = security_products()
        atomic_write(data_dir() / "leaks.json", json.dumps({"t": time.time(), "checks": res, "products": prods}))
        self.state["leaks"] = sum(not r["ok"] for r in res)

    def t_hosts(self):
        """DNS shield: URLhaus malware domains and, if chosen, noah.shield's tracker list - one hosts block."""
        want = []
        if self.s["dns_shield_hosts"]:
            want += self.feeds.bad_hosts()
        if self.s["block_trackers"]:
            from .noah import rule_domains
            want += rule_domains()
        want = sorted(set(want))
        sig = hash(tuple(want))
        if sig == self.state.get("hosts_sig"):
            return
        try:
            feedmod.apply_hosts(want)
            self.state["hosts_sig"] = sig
            if want:
                self.j.add("info", "update", f"DNS shield: {len(want)} domains blocked system-wide")
        except OSError as ex:
            self.errors["hosts"] = f"needs the installed engine: {ex}"

    def t_sentry(self):
        """Microphone / camera / hidden-capture watch. Reminds you while the mic stays on."""
        from . import sentry
        snap = sentry.collect()
        self.state["sentry"] = snap
        mic = snap["mic"]
        if mic.get("listening_while_off"):
            self.alert_once("sentry:mic-off", {"severity": "high", "kind": "sentry",
                "title": "Something is using the microphone while it's turned off",
                "detail": "Using it now: " + ", ".join(u["app"] for u in mic["using"]) + ". This shouldn't be possible with mic access off."})
        elif mic.get("on"):
            # a fresh reminder every ~5 minutes while the mic stays live
            last = self.state.setdefault("_mic_reminded", 0)
            if time.time() - last > 300:
                self.state["_mic_reminded"] = time.time()
                names = ", ".join(u["app"] for u in mic["using"]) or "an app"
                self.emit({"severity": "medium", "kind": "sentry", "title": "Your microphone is on",
                           "detail": f"{names} is listening right now. If you didn't start it, close it or turn the mic off."})
        else:
            self.state["_mic_reminded"] = 0
        cam = snap["camera"]
        if cam.get("on"):
            self.alert_once("sentry:cam", {"severity": "medium", "kind": "sentry", "title": "Your camera is on",
                "detail": ", ".join(u["app"] for u in cam["using"]) + " is using the camera."}, cool=300)
        scr = snap["screen"]
        for c in scr.get("capturers", []):
            self.alert_once("sentry:cap:" + c["process"], {"severity": "high", "kind": "sentry",
                "title": "Your screen is being captured",
                "detail": c["what"] + " is recording or streaming your screen right now."}, cool=600)
        if self.s.get("block_hidden_capture", True):
            self._guard_capture(sentry)
        if scr.get("recall_on") and not self.s.get("block_hidden_capture", True):
            self.alert_once("sentry:recall", {"severity": "high", "kind": "sentry",
                "title": "Windows Recall is taking snapshots of your screen",
                "detail": "Recall saves a picture of everything you do every few seconds. Turn it off in Protect your PC."}, cool=3600)

    def _guard_capture(self, sentry, kill=None):
        """Stop invisible screen capture: enforce the border + Recall policy (hourly), and stop an unsigned
        program caught capturing without the border, then remove it (unless the hardware needs it)."""
        now = time.time()
        if now - self.state.get("_capture_guard_t", 0) > 3600:
            self.state["_capture_guard_t"] = now
            try:
                changed = sentry.enforce_capture_guards()
            except OSError:
                changed = []
            if changed:
                self.emit({"severity": "medium", "kind": "sentry", "blocked": True, "title": "hidden screen capture blocked",
                           "detail": "; ".join(changed) + "."})
        from .hwguard import needed_by_hardware
        from .scanner import authenticode
        for c in sentry.hidden_capturers():
            exe = c.get("exe")
            if not exe or not Path(exe).is_file() or needed_by_hardware(exe):
                continue
            try:
                signed = authenticode(Path(exe)) == "Valid"
            except Exception:
                signed = False
            if signed:
                self.alert_once("sentry:hidden:" + exe, {"severity": "high", "kind": "sentry",
                                "title": f"{Path(exe).name} captured your screen without the border",
                                "detail": "it is signed by its publisher, so it was left running; the border is now required."}, cool=3600)
                continue
            (kill or self._kill_exe)(exe)
            r = self.scanner.scan(exe)
            r["verdict"] = "malicious" if r["verdict"] == "malicious" else "suspicious"
            r["reasons"] = ["unsigned program capturing the screen invisibly"] + r["reasons"]
            ev = self.react(Path(exe), r) or {}
            self.emit({"severity": "high", "kind": "sentry", "blocked": bool(ev.get("blocked")),
                       "title": f"stopped hidden screen capture by {Path(exe).name}", "detail": ev.get("detail", "")})

    @staticmethod
    def _kill_exe(exe):
        import psutil
        target = os.path.normcase(os.path.abspath(exe))
        for p in psutil.process_iter(["exe", "pid"]):
            try:
                if p.info["exe"] and os.path.normcase(p.info["exe"]) == target and p.info["pid"] != os.getpid():
                    p.kill()
            except Exception:
                continue

    def t_assets(self):
        """Roll-call of devices on your network and paired to this PC; alerts on a stranger."""
        from . import assets
        try:
            r = assets.scan()
        except Exception:
            return
        self.state["assets"] = {"present": r["present"], "total": r["total"]}
        for rec in r["new"]:
            if rec.get("trusted"):
                continue
            self.emit({"severity": "medium", "kind": "asset",
                       "title": f"New {rec['kind']} on your network: {rec.get('name') or rec.get('mac') or 'unknown device'}",
                       "detail": "First time this device has been seen. If it's yours, mark it trusted in Devices; if not, it's sharing your network."})

    def t_radar(self):
        from .radar import Radar
        for e in Radar().tick():
            self.emit(e)

    def t_defender(self):
        self.state["defender"] = defender_status()

    def t_integrity(self):
        from .integrity import check
        result = check()
        self.state['integrity'] = result
        if result['status'] in ('changed', 'collection_failed'):
            self.alert_once('integrity:' + json.dumps(result, sort_keys=True),
                {'severity':'medium', 'kind':'integrity', 'title':'Aureon resource integrity needs review',
                 'detail':json.dumps(result)[:1200]}, cool=3600)

    def t_posture(self):
        try:
            from aureon.audit import run_audit
            rep = run_audit()
            self.state["posture"] = rep
            for r in rep["results"]:
                if r["status"] == "FAIL":
                    self.emit({"severity": "medium", "kind": "posture", "title": f"Weak setting: {r['check']}", "detail": r["detail"]})
        except Exception as ex:
            self.state["posture"] = {"error": str(ex)}

    def t_feeds(self):
        on = feedmod.online()
        self.state["online"] = on
        if not on:
            self.next["feeds"] = time.time() + 900       # try again soon; the link check also calls it back on reconnect
            return {"_module_status": "offline_cached"}
        rep = self.feeds.update(self.rep, key=self.s.get("abusech_key", ""))
        self.state["feeds"] = rep
        self.j.add("info", "update", "Threat feeds updated", ", ".join(f"{k}: {v}" for k, v in rep.items()))
        self.next["hosts"] = 0                    # fresh lists -> refresh the DNS shield
        exe = mpcmdrun()
        if exe:
            def sig_update():
                try:
                    subprocess.run([str(exe), "-SignatureUpdate"], capture_output=True, timeout=600,
                                   creationflags=child_flags())
                except (OSError, subprocess.SubprocessError):
                    pass
            threading.Thread(target=sig_update, name="aureon-sigupdate", daemon=True).start()
        return {"_module_status": "partial" if any(not isinstance(v, int) for v in rep.values()) else "ok"}

    def t_report(self):
        evs = [e for e in self.j.recent(2000) if e["t"] > time.time() - 86400]
        hi = [e for e in evs if e["severity"] == "high"]
        md = [e for e in evs if e["severity"] == "medium"]
        base = self.state.get("_report_base") or {}
        counts = self.state["counts"]
        day = {k: counts.get(k, 0) - base.get(k, 0) for k in ("scanned", "quarantined")}   # since the last report, not since start
        self.state["_report_base"] = dict(counts)
        text = (f"Last 24h: {len(hi)} high, {len(md)} medium alerts, {day['scanned']} files scanned, "
                f"{day['quarantined']} quarantined.")
        text += "\n\n" + summarize(evs)
        (data_dir() / "report.md").write_text(f"# Aureon daily report\n\n{text}\n", encoding="utf-8")
        self.j.add("info", "report", "Daily security report ready", text[:400])

    # ------------------------------------------------------------------ the hardware organism (organs/, 0.7.0)
    def _body(self):
        if os.name != "nt" and not getattr(self, "_organ_readers", None):
            return None                          # the organs read Windows' registry, WMI and event logs
        if getattr(self, "body", None) is None:
            from .organs import Body
            self.body = Body(readers=getattr(self, "_organ_readers", None))
        return self.body

    def _organ_run(self, fn, publish=True):
        body = self._body()
        if body is None:
            return {"_module_status": "unavailable"}
        for e in getattr(body, fn)():
            if e["severity"] != "info" or e.get("organ") in ("firmware", "dormouse"):
                self.emit({k: v for k, v in e.items() if k != "at"})
        if publish or time.time() - getattr(self, "_organ_published", 0) > 30:
            self._organ_published = time.time()
            self.state["organs"] = body.summary()
            for inc in self.state["organs"].get("incidents", []):
                if inc["severity"] in ("medium", "high"):
                    self.alert_once(f"organ-incident:{inc['subject']}:{int(inc['first'])}", {
                        "severity": inc["severity"], "kind": "organ", "title": f"Hardware incident: {len(inc['sources'])} independent signs agree",
                        "detail": f"{inc['subject']} · " + " · ".join(inc["titles"][:3]), "subject": inc["subject"]})
        return None

    def t_organs_fast(self):
        return self._organ_run("fast", publish=False)

    def t_organs(self):
        return self._organ_run("minute")

    def t_organs_deep(self):
        return self._organ_run("deep")

    def t_firmware(self):
        return self._organ_run("check_firmware")

    def t_organs_lab(self):
        body = self._body()
        if body is None:
            return {"_module_status": "unavailable"}
        lab = body.lab()
        if lab["accepted"] < lab["total"]:
            self.j.add("low", "organ", "hardware lab: an organ failed its synthetic trial",
                       ", ".join(t["organ"] for t in lab["trials"] if t["verdict"] != "accept"))
        self.state["organs"] = body.summary()

    def t_inbox(self):
        box = data_dir() / "inbox"
        box.mkdir(exist_ok=True)
        for p in sorted(box.glob("*.json"))[:20]:
            try:
                req = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                req = {}
            p.unlink(missing_ok=True)
            kind = req.get("type")
            if kind == "scan" and isinstance(req.get("path"), str) and req["path"]:
                p = Path(req["path"])
                if self._scan_allowed(p):
                    self.start_scan([p], kind="folder")
                else:
                    self.j.add("low", "scan", "a scan request was ignored",
                               "the inbox only takes scans of your own folders and drives, not windows, program or aureon folders.")
            elif kind == "full_scan":
                self.start_scan(None, kind="full")
            elif kind == "scan_cancel":
                self.jobs.stop()
            elif kind == "update_feeds":
                self.next["feeds"] = 0
            elif kind == "posture":
                self.next["posture"] = 0
            elif kind == "report":
                self.next["report"] = 0
            elif kind == "radar":
                self.next["radar"] = 0
            elif kind == "devices":
                self.next["devices"] = 0
            elif kind == "leaks":
                self.next["leaks"] = 0
            elif kind == "organs" and isinstance(req.get("action"), str):
                body = self._body()
                if body is not None:
                    ok = body.request(req)          # approve only works for a device plugged in now (see organs/treaty.py)
                    self.j.add("info", "organ", f"hardware organism: {req['action']} {'done' if ok else 'refused'}",
                               str(req.get("device", ""))[:120])
                    self.state["organs"] = body.summary()
            elif kind == "reload":
                old = self.s.get("watch_folders")
                self.s = self.settings_store.load()
                self.scanner = Scanner(self.s, self.rep)
                self.next["hosts"] = 0
                self.next["node"] = 0
                if self.s.get("watch_folders") != old:          # new folders are watched now, not after a restart
                    self.watch = FolderWatch(self.s["watch_folders"], self._queue_file)
            # anything else is ignored: the inbox is writable by normal users, so it only takes harmless requests

    @staticmethod
    def _scan_allowed(p):
        """The inbox is writable by any signed-in user and the engine is SYSTEM: a request may not point it at
        Windows, installed programs or Aureon's own data, where a removal would be a privilege it lends out."""
        try:
            p = p.resolve()
        except OSError:
            return False
        if not p.exists():
            return False
        bad = [data_dir()]
        for var in ("WINDIR", "SYSTEMROOT", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA"):
            if os.environ.get(var):
                bad.append(Path(os.environ[var]))
        for b in bad:
            try:
                b = b.resolve()
            except OSError:
                continue
            if p == b or b in p.parents:
                return False
        return True

    def start_scan(self, roots, kind="full"):
        """Every scan (button, folder, schedule) runs here in the 24/7 engine, so closing or switching the
        dashboard can't stop it. Findings go through the same autopilot as real-time protection."""
        from .scan_jobs import ordered_roots
        if self.jobs.snapshot()["status"] in ("running", "cancelling"):
            if roots and len(self._scan_requests) < 10:
                self._scan_requests.append((roots, kind))         # run after the current one
            return False
        settings = {**self.s, "use_defender_engine": kind != "full"}  # defender scans the disk on its own schedule
        self.jobs.start(Scanner(settings, self.rep), roots=roots if roots else ordered_roots(),
                        exclusions=[data_dir()], limit=200000 if kind == "full" else 50000, journal=self.emit,
                        react=self.react, kind=kind, on_done=self._scan_done)
        return True

    def _scan_done(self, snap):
        if snap.get("kind") == "full" and snap.get("status") == "completed":
            self.last_full_scan = time.time()
            atomic_write(data_dir() / "last-full-scan.json", json.dumps({"t": self.last_full_scan}))
        n = snap.get("finding_count", 0)
        removed = snap.get("auto_quarantined", 0)
        self.j.add("medium" if n else "info", "scan",
                   f"{'scheduled ' if snap.get('scheduled') else ''}{snap.get('kind', 'full')} scan {snap.get('status')}: {snap.get('scanned', 0):,} files",
                   f"{n} finding{'s' if n != 1 else ''}, {removed} removed automatically, {snap.get('skipped', 0):,} skipped.")
        if self._scan_requests:
            roots, kind = self._scan_requests.pop(0)
            self.start_scan(roots, kind)

    def t_netguard(self):
        """Close risky and discovery ports (firewall group 'aureon.defender guard'), treat open wi-fi as public,
        and leave a fake open copy of a network this PC only knows with a password."""
        from . import netguard
        from .core import load_json
        now = time.time()
        if now - self.state.get("_netguard_rules_t", 0) > 6 * 3600:
            self.state["_netguard_rules_t"] = now
            added = netguard.ensure_rules()
            if added:
                self.emit({"severity": "medium", "kind": "network", "blocked": True, "title": f"closed {len(added)} risky network door{'s' if len(added) != 1 else ''}",
                           "detail": "on public networks: file sharing, remote desktop and the discovery chatter that announces this pc. "
                                     "on every network: telnet, ftp and vnc. home printers, nas and casting keep working."})
        from .wifi_shield import interface
        iface = interface()
        known_p = data_dir() / "wifi-known.json"
        actions, known = netguard.decide_wifi(iface, load_json(known_p, {}) or {})
        atomic_write(known_p, json.dumps(known))
        ssid = iface.get("ssid", "")
        if "disconnect" in actions and netguard.disconnect():
            self.emit({"severity": "high", "kind": "wifi", "blocked": True, "title": f"left a fake copy of {ssid}",
                       "detail": f"this pc has only ever joined {ssid} with a password; this one was open. windows will reconnect to the real network."})
        elif "public" in actions and netguard.set_public():
            self.emit({"severity": "medium", "kind": "wifi", "blocked": True, "title": f"{ssid or 'this wi-fi'} is open, so it's treated as public",
                       "detail": "file sharing, discovery and remote access are closed while you're on it."})
        self.state["netguard"] = {"ssid": ssid, "auth": iface.get("auth"), "actions": actions}
        return None

    def t_link(self):
        """Online or offline, protection is the same; this only notices the change. Offline, everything runs from the
        saved threat lists. Back online after an outage, stale lists and Defender's signatures are fetched at once."""
        now = time.time()
        on = feedmod.online()
        was = self.state.get("online")
        self.state["online"] = on
        if on:
            down = self.state.pop("offline_since", None)
            if was is False and down and now - down >= BACK_ONLINE_AFTER:
                ages = [a for a in (self.feeds.age_hours(k) for k in feedmod.FEEDS) if a is not None]
                stale = not ages or max(ages) >= 6
                if stale:
                    self.next["feeds"] = 0
                self.j.add("info", "update", "back online",
                           f"offline for {round((now - down) / 60)} min; protection ran from the saved lists."
                           + (" fetching fresh threat lists now." if stale else ""))
            self.state.setdefault("online_since", now)
            return None
        self.state.pop("online_since", None)
        since = self.state.setdefault("offline_since", now)
        if now - since >= BACK_ONLINE_AFTER and not self.state.get("_offline_noted") == since:
            self.state["_offline_noted"] = since
            self.j.add("info", "update", "working offline",
                       "no internet for a few minutes. every check keeps running from the saved threat lists; "
                       "they refresh as soon as the connection is back.")
        return {"_module_status": "offline_cached"}

    def t_node(self):
        """The Aureon Node (a Pi on this network) serves its report; the engine fetches it every minute, checks it
        (LAN address only, size, shape, and the shared key's signature when one is set) and keeps it for the
        Network & power page. New findings on the Node become journal lines like any other."""
        url = self.s.get("node_report_url") or ""
        if not url:
            return {"_module_status": "off"}
        from aureon.security_node import fetch_report
        try:
            rep = fetch_report(url, key=self.s.get("node_key") or None)
        except (OSError, ValueError) as ex:
            self.state["node"] = {"ok": False, "error": str(ex)[:300], "t": time.time()}
            self.alert_once("node:unreachable", {"severity": "low", "kind": "node", "title": "the aureon node isn't answering",
                            "detail": f"{str(ex)[:200]}. the pc keeps protecting itself; the node's view returns when it answers."}, cool=6 * 3600)
            return {"_module_status": "partial"}
        atomic_write(data_dir() / "security-node.json", json.dumps(rep))
        self.state["node"] = {"ok": True, "t": time.time(), "findings": len(rep.get("findings", [])),
                              "signed": "signed with" in rep.get("provenance_fetched", "")}
        for f in rep.get("findings", []):
            if f.get("level") in ("medium", "high"):
                self.alert_once("node:" + f["text"][:120], {"severity": f["level"], "kind": "node", "title": "the aureon node noticed something",
                                "detail": f["text"][:400]}, cool=6 * 3600)
        return None

    def t_full_scan(self):
        """Every 3 days (scaled by hardware tier, never more than 5): a full scan, quietly, when the PC isn't busy."""
        if not hasattr(self, "last_full_scan"):
            from .core import load_json
            self.last_full_scan = (load_json(data_dir() / "last-full-scan.json", {}) or {}).get("t", 0)
            if not self.last_full_scan:                      # first run: start the clock instead of scanning at install
                self.last_full_scan = time.time() - 2 * 86400
                atomic_write(data_dir() / "last-full-scan.json", json.dumps({"t": self.last_full_scan}))
        every = min(5, 3 * self.hw.get("interval_scale", 1.0)) * 86400
        if time.time() - self.last_full_scan < every:
            return None
        if not self.gov.power.get("plugged", True) and (self.gov.power.get("percent") or 100) < 50:
            return {"_module_status": "deferred"}
        if self.start_scan(None, kind="full"):
            with self.jobs.lock:
                self.jobs.state["scheduled"] = True
        return None

    def queue_scan(self, root: Path):
        """Requested scans run on their own worker thread so real-time sensors never wait behind them."""
        with self._scan_lock:
            if len(self._scan_queue) >= 10 or root in self._scan_queue:
                return False
            self._scan_queue.append(root)
            if self._scan_thread is None or not self._scan_thread.is_alive():
                self._scan_thread = threading.Thread(target=self._scan_worker, name="aureon-scan", daemon=True)
                self._scan_thread.start()
        return True

    def _scan_worker(self):
        while not self.stop.is_set():
            with self._scan_lock:
                if not self._scan_queue:
                    self._scan_thread = None
                    return
                root = self._scan_queue.pop(0)
            try:
                self.scan_path(root)
            except Exception as ex:
                self.j.add("low", "scan", f"a scan couldn't finish: {root}", f"{ex.__class__.__name__}: {ex}")

    @staticmethod
    def _iter_files(root: Path, limit):
        n = 0
        for dirpath, dirs, names in os.walk(root, followlinks=False):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(dirpath, d))]
            for name in names:
                p = Path(dirpath) / name
                try:
                    if not p.is_file() or p.is_symlink():
                        continue
                except OSError:
                    continue
                yield p
                n += 1
                if n >= limit:
                    return

    def scan_path(self, root: Path, emit_clean=True, limit=20000):
        files = [root] if root.is_file() else self._iter_files(root, limit)
        found = n = 0
        for p in files:
            if self.stop.is_set():
                break
            n += 1
            e = self.on_file(p)
            if e:
                found += 1
                self.emit(e)
            if n % 200 == 0 and not self.gov.power["plugged"]:
                time.sleep(0.05)                 # yield on battery: a long scan shouldn't pin a core
        self.j.add("info", "scan", f"Scan finished: {root}", f"{n} files, {found} findings")
        return found

    # ---------------- loop ----------------
    def write_status(self):
        st = dict(self.state, heartbeat=time.time(), settings={k: ("set" if v else "") if k in SECRET_KEYS else v for k, v in self.s.items()},   # status.json is readable by every user
                  reputation=self.rep.count(),
                  feeds_age={k: self.feeds.age_hours(k) for k in feedmod.FEEDS}, quarantine=len(self.vault.list()),
                  pid=os.getpid(), errors=dict(self.errors), power=self.gov.snapshot(), scan_job=self._scan_snapshot())
        atomic_write(data_dir() / "status.json", json.dumps(st, default=str))

    def _scan_snapshot(self):
        if not hasattr(self, "jobs"):
            return None
        snap = self.jobs.snapshot()
        snap["findings"] = snap.get("findings", [])[-200:]
        snap["diagnostics"] = snap.get("diagnostics", [])[-50:]
        snap["next_full_scan"] = getattr(self, "last_full_scan", 0) + min(5, 3 * self.hw.get("interval_scale", 1.0)) * 86400 if getattr(self, "last_full_scan", 0) else None
        return snap

    SLOW = {"wifi", "persistence", "defender", "posture", "feeds", "report", "vitals", "radar", "devices", "defender_relay", "sentry", "assets",
            "leaks", "hosts", "backups", "trash", "device_traces", "drain", "drivers", "full_scan", "netguard", "link", "node",
            "organs", "organs_deep", "firmware", "organs_lab"}

    def run_once(self, which="all", gen=None):
        now = time.time()
        if not hasattr(self, "gov"):
            self.gov = Governor()
        if not hasattr(self, "hw"):
            self.hw = {}
        stalled = self.__dict__.setdefault("_stalled", set())
        busy = self.__dict__.setdefault("_busy", {})
        self.gov.sample(now)
        for name, every, fn, setting in self.tasks:
            if which == "fast" and name in self.SLOW or which == "slow" and name not in self.SLOW:
                continue
            if gen is not None and gen != getattr(self, "_slow_gen", gen):
                return                                   # this loop was replaced while a check hung: let the new one run
            if name in stalled:
                self.state["modules"][name] = "stalled"
                continue
            if setting and not self.s.get(setting, True):
                self.state["modules"][name] = "off"
                continue
            if now >= self.next[name]:
                if self.next[name] and self.gov.should_defer(name, now):
                    self.next[name] = now + 60           # machine busy: look again in a minute (bounded, see governor)
                    self.state["modules"][name] = "deferred"
                    continue
                self.next[name] = now + self.gov.interval(name, every)
                busy[which] = (name, time.time(), gen)
                try:
                    result = fn()
                    self.state["modules"][name] = result.get("_module_status", "ok") if isinstance(result, dict) else "ok"
                    self.errors.pop(name, None)
                except Exception as ex:
                    self.state["modules"][name] = "error"
                    if name not in self.errors:
                        self.j.add("low", "engine", f"{name} module error", f"{ex.__class__.__name__}: {ex}")
                    self.errors[name] = f"{ex.__class__.__name__}: {ex}"
                finally:
                    if busy.get(which, (None, 0, None))[2] == gen:
                        busy.pop(which, None)
                    if name in stalled:                  # a hung check finally returned: it may run again
                        stalled.discard(name)
                        self.errors.pop(name, None)
        if which != "fast":
            self._save_schedule(now)
        if which != "slow" and self._status_due(now):
            self.write_status()

    def _status_due(self, now):
        """status.json used to be rewritten every second, 24/7 (gigabytes a day on an SSD). Now: every second while a
        scan runs or a count moves, otherwise every 5 s, well inside the agent's 30 s heartbeat check."""
        key = (json.dumps(self.state.get("counts"), sort_keys=True), self.jobs.snapshot().get("status") if hasattr(self, "jobs") else None,
               json.dumps(self.state.get("modules"), sort_keys=True))
        busy = key[1] in ("running", "cancelling")
        if busy or key != getattr(self, "_status_key", None) or now - getattr(self, "_status_t", 0) >= 5:
            self._status_key, self._status_t = key, now
            return True
        return False

    # ---------------- staying alive ----------------
    def _load_schedule(self):
        """After a restart, slow checks keep the times they were due: a crash, an update or a reboot doesn't
        re-download the feeds, re-hash every driver and rewrite the daily report all at once."""
        from .core import load_json
        saved = load_json(data_dir() / "schedule.json", {}) or {}
        now = time.time()
        for name, every, *_ in self.tasks:
            t = saved.get(name)
            if every >= REMEMBER_AFTER and isinstance(t, (int, float)) and t > now:
                self.next[name] = min(t, now + every * 4)    # a wrong clock can't push a check away for ever
        alerts = load_json(data_dir() / "alerts-seen.json", {}) or {}
        self.alerted.update({k: v for k, v in alerts.items() if isinstance(v, (int, float)) and now - 7 * 86400 < v <= now + 60})

    def _save_schedule(self, now):
        if now - getattr(self, "_schedule_saved", 0) < 60:
            return
        self._schedule_saved = now
        keep = {name: round(self.next.get(name, 0)) for name, every, *_ in getattr(self, "tasks", [])
                if every >= REMEMBER_AFTER and self.next.get(name, 0) > now}
        recent = {k: round(v) for k, v in getattr(self, "alerted", {}).items() if now - v < 7 * 86400}
        if not keep and not recent and not getattr(self, "_schedule_written", False):
            return
        self._schedule_written = True
        try:
            atomic_write(data_dir() / "schedule.json", json.dumps(keep))
            atomic_write(data_dir() / "alerts-seen.json", json.dumps(dict(sorted(recent.items(), key=lambda kv: kv[1])[-3000:])))
        except OSError:
            pass

    def _start_slow(self):
        self._slow_gen = getattr(self, "_slow_gen", 0) + 1
        gen = self._slow_gen

        def slow():
            while not self.stop.is_set() and gen == self._slow_gen:
                try:
                    self.run_once("slow", gen=gen)
                except Exception as ex:          # never let one bad cycle stop protection
                    self.errors["slow-loop"] = repr(ex)
                self.stop.wait(5.0)
        self._slow_thread = threading.Thread(target=slow, name=f"aureon-slow-{gen}", daemon=True)
        self._slow_thread.start()

    def watchdog(self, now=None):
        """Run from the fast loop: if a slow check hangs (a stuck PowerShell, a dead network share) or the slow loop
        died, set that check aside and start a fresh slow loop, so every other check keeps its schedule."""
        now = now or time.time()
        busy = getattr(self, "_busy", {}).get("slow")
        hung = busy and now - busy[1] > STALL_AFTER
        dead = getattr(self, "_slow_thread", None) is not None and not self._slow_thread.is_alive()
        if not hung and not dead:
            return None
        if hung:
            name = busy[0]
            self.__dict__.setdefault("_stalled", set()).add(name)
            self._busy.pop("slow", None)
            self.errors[name] = f"set aside: still running after {round((now - busy[1]) / 60)} min"
            self.j.add("medium", "engine", f"the {name} check got stuck, so it was set aside",
                       "every other check carries on. it runs again by itself once it lets go.")
        self._start_slow()
        return busy[0] if hung else "slow-loop"


    def run(self):
        """Fast sensors (real-time, canary, USB, network) never wait behind slow checks."""
        lower_own_priority()
        self.j.add("info", "engine", f"Aureon engine {VERSION} started", f"pid {os.getpid()}, data {data_dir()}")

        self._start_slow()
        while not self.stop.is_set():
            try:
                self.run_once("fast")
                self.watchdog()
            except Exception as ex:
                self.errors["fast-loop"] = repr(ex)
            self.stop.wait(1.0)
