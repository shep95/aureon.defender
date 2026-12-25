"""Artificial pain receptors (Project 74 202, with Fire Salamander 163, Canary 017, Silverfish 178; Volume III
Hummingbird thermal seasons A281-A290).

Receptors and their Windows sources:
  structural   disk bad blocks (disk 7), paging errors (disk 51), I/O retries (disk 153), NTFS corruption (Ntfs 55, 98)
  electrical   unexpected power loss (Kernel-Power 41), hardware errors (WHEA-Logger 18, 19, 46, 47)
  thermal      ACPI thermal zones / psutil sensors, only when they report
  exhaustion   battery below 60% of design capacity, system drive under 5% free
Arithmetic, no learned model:
  urgency = weight[receptor] * severity * persistence * (1 + log10(count))
  persistence = share of the last 12 checks in which the receptor was active
A one-off spike therefore ranks below errors that keep returning. Fire Salamander fits a least-squares slope over the
last 6 temperatures and raises pain when the 5-minute forecast crosses the critical line, before it happens.
"""
import os
import re
import subprocess
import time

from ._base import NOWIN, Store, event, log10p, slope

ORGAN = "nociceptor"
WEIGHT = {"structural": 1.0, "electrical": 0.9, "thermal": 0.6, "exhaustion": 0.5}
KEEP = 12
CRITICAL_C = 95.0
HOT_C = 85.0
# (provider, event id) -> (receptor, severity 0..1, plain name, what to do)
SIGNS = {
    ("disk", 7): ("structural", 1.0, "bad blocks on a disk", "Back up now; the disk is losing sectors."),
    ("disk", 51): ("structural", 0.7, "paging errors on a disk", "Back up and check the disk's cable or slot."),
    ("disk", 153): ("structural", 0.5, "disk operations that had to be retried", "Back up; check the disk's health in the maker's tool."),
    ("Ntfs", 55): ("structural", 0.8, "file-system corruption", "Run chkdsk on that drive after a backup."),
    ("Ntfs", 98): ("structural", 0.6, "a volume that needed repair", "Run chkdsk on that drive after a backup."),
    ("Microsoft-Windows-Kernel-Power", 41): ("electrical", 0.6, "unexpected power loss", "Check the charger, battery or power supply."),
    ("Microsoft-Windows-WHEA-Logger", 18): ("electrical", 1.0, "a fatal hardware error", "Note the time; check cooling, memory and the power supply."),
    ("Microsoft-Windows-WHEA-Logger", 19): ("electrical", 0.4, "corrected processor or memory errors", "Usually heat or unstable overclock/undervolt; check cooling."),
    ("Microsoft-Windows-WHEA-Logger", 46): ("electrical", 0.8, "a hardware error that stopped a device", "Check that device's driver and firmware."),
    ("Microsoft-Windows-WHEA-Logger", 47): ("electrical", 0.3, "corrected PCIe errors", "Reseat the card or drive; update chipset drivers."),
}


def read_events_windows(hours=24):
    """{(provider, id): count} from the System log in the last `hours`."""
    if os.name != "nt":
        return {}
    ms = int(hours * 3600 * 1000)
    ids = " or ".join(f"EventID={i}" for i in sorted({i for _, i in SIGNS}))
    try:
        out = subprocess.run(["wevtutil", "qe", "System", f"/q:*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]",
                              "/c:500", "/rd:true", "/f:xml"], capture_output=True, text=True, timeout=40,
                             creationflags=NOWIN, encoding="utf-8", errors="ignore").stdout
    except Exception:
        return {}
    return parse_events_xml(out)


def parse_events_xml(xml):
    counts = {}
    for ev in re.findall(r"<Event[ >].*?</Event>", xml or "", re.S):
        p = re.search(r"<Provider Name=['\"]([^'\"]+)", ev)
        i = re.search(r"<EventID[^>]*>(\d+)</EventID>", ev)
        if p and i:
            key = (p.group(1), int(i.group(1)))
            if key in SIGNS:
                counts[key] = counts.get(key, 0) + 1
    return counts


def read_temps():
    """[(label, celsius)] from psutil where supported, then ACPI thermal zones (SYSTEM only). Never inferred."""
    out = []
    try:
        import psutil
        for group, rows in (getattr(psutil, "sensors_temperatures", lambda: {})() or {}).items():
            for r in rows:
                if r.current:
                    out.append((f"{group} {r.label}".strip(), float(r.current)))
    except Exception:
        pass
    if not out and os.name == "nt":
        try:
            from ..hardware import _q, _wmi
            for r in _q(_wmi(r"root\wmi"), "SELECT InstanceName, CurrentTemperature FROM MSAcpi_ThermalZoneTemperature",
                        ["InstanceName", "CurrentTemperature"]):
                if r.get("CurrentTemperature"):
                    c = r["CurrentTemperature"] / 10.0 - 273.15
                    if 0 < c < 130:
                        out.append((str(r.get("InstanceName") or "thermal zone").split("\\")[-1], round(c, 1)))
        except Exception:
            pass
    return out


def read_exhaustion():
    """[(name, severity 0..1, plain, advice)] for battery wear and a nearly full system drive."""
    out = []
    try:
        import psutil
        du = psutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\" if os.name == "nt" else "/")
        free = du.free / du.total if du.total else 1
        if free < 0.05:
            out.append(("disk_full", 0.6, f"the system drive is {100 - free * 100:.0f}% full", "Free space: Windows and updates fail on a full drive."))
    except Exception:
        pass
    try:
        from ..hardware import battery
        b = battery()
        if b and b.get("health_pct") is not None and b["health_pct"] < 60:
            out.append(("battery_wear", 0.5, f"the battery holds {b['health_pct']}% of its original charge", "Plan a battery replacement; worn cells can swell."))
    except Exception:
        pass
    return out


class Nociceptor:
    def __init__(self, store=None, events_reader=None, temps_reader=None, exhaustion_reader=None):
        self.store = store or Store(ORGAN)
        self.events_reader = events_reader or read_events_windows
        self.temps_reader = temps_reader or read_temps
        self.exhaustion_reader = exhaustion_reader or read_exhaustion
        self.state = self.store.load({})
        self.state.setdefault("receptors", {})
        self.state.setdefault("temps", {})

    # thermal: every minute
    def sample_temps(self, now=None):
        now = now or time.time()
        hot_now = []
        for label, c in self.temps_reader():
            hist = self.state["temps"].setdefault(label, [])
            hist.append([now, c])
            del hist[:-6]
            per_min = slope([(t / 60.0, y) for t, y in hist]) if len(hist) >= 3 else 0.0
            forecast = c + per_min * 5
            if c >= HOT_C or forecast >= CRITICAL_C:
                hot_now.append((label, c, per_min, forecast))
        self._observe("thermal", bool(hot_now), {f"thermal:{l}": (0.9 if f >= CRITICAL_C else 0.5,
                      f"{l} at {c:.0f} °C, rising {p:+.1f} °C/min (5-min forecast {f:.0f} °C)",
                      "Check vents and fans; close heavy work until it cools.") for l, c, p, f in hot_now})
        self.state["temps_checked"] = now
        out = self.events(now)
        self.store.save(self.state)
        return out

    # structural / electrical / exhaustion: every 30 minutes
    def sample_deep(self, now=None):
        now = now or time.time()
        counts = self.events_reader()
        for receptor in ("structural", "electrical"):
            signs = {}
            for (prov, eid), n in counts.items():
                r, sev, plain, advice = SIGNS[(prov, eid)]
                if r == receptor:
                    signs[f"{prov}:{eid}"] = (sev, f"{n}× {plain} in the last day", advice, n)
            self._observe(receptor, bool(signs), signs)
        ex = {name: (sev, plain, advice) for name, sev, plain, advice in self.exhaustion_reader()}
        self._observe("exhaustion", bool(ex), ex)
        self.state["deep_checked"] = now
        out = self.events(now)
        self.store.save(self.state)
        return out

    def _observe(self, receptor, active, signs):
        r = self.state["receptors"].setdefault(receptor, {"history": [], "signs": {}})
        r["history"].append(1 if active else 0)
        del r["history"][:-KEEP]
        r["signs"] = {k: list(v) for k, v in signs.items()}

    def queue(self):
        """Priority queue of current pains, most urgent first."""
        out = []
        for receptor, r in self.state["receptors"].items():
            hist = r.get("history") or []
            persistence = sum(hist) / len(hist) if hist else 0
            for key, s in (r.get("signs") or {}).items():
                sev, plain, advice = s[0], s[1], s[2]
                count = s[3] if len(s) > 3 else 1
                urgency = WEIGHT[receptor] * sev * persistence * (1 + log10p(count))
                out.append({"receptor": receptor, "key": key, "urgency": round(urgency, 3), "persistence": round(persistence, 2),
                            "what": plain, "advice": advice,
                            "severity": "high" if urgency >= 0.6 else "medium" if urgency >= 0.3 else "low" if urgency >= 0.1 else "info"})
        return sorted(out, key=lambda x: -x["urgency"])

    def events(self, now):
        """One journal line per pain that crossed into medium/high, repeated only when it gets worse."""
        out = []
        told = self.state.setdefault("told", {})
        rank = {"info": 0, "low": 1, "medium": 2, "high": 3}
        for p in self.queue():
            if rank[p["severity"]] >= 2 and rank[p["severity"]] > rank.get(told.get(p["key"]), 0):
                told[p["key"]] = p["severity"]
                out.append(event(ORGAN, p["severity"], f"Hardware pain ({p['receptor']}): {p['what']}", p["advice"], f"pain:{p['key']}", now))
        for k in [k for k in told if k not in {p["key"] for p in self.queue()}]:
            told.pop(k)
        return out
