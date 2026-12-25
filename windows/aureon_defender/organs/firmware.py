"""Boot chambers and firmware generations (Volume III A321-A340, Project 74 074 "01 Device").

The boot chain is read as ordered chambers: firmware type, system firmware, Secure Boot, TPM, virtualization-based
security, then every capsule firmware component Windows tracks (system firmware, ME/PSP, docks, Thunderbolt, storage).
Each reading is compared with the approved generation:
  version up          generation advanced (note, with date)
  version down        rollback (high): downgrades reopen fixed holes
  not comparable      ambiguous generation (medium), never guessed
  new component       unknown component (medium); one gone: low
  Secure Boot off, TPM gone/disabled: high; memory integrity stopped: medium
Boot timings (Diagnostics-Performance event 100): a boot slower than median + 4 MAD and 1.5x median is a low note
once 5 boots are known.
"""
import os
import re
import subprocess
import time

from ._base import NOWIN, Store, event, mad, median, version_tuple

ORGAN = "firmware"
BOOT_KEEP = 30


def compare_versions(old, new):
    """'up', 'down', 'same' or 'ambiguous'."""
    if str(old).strip() == str(new).strip():
        return "same"
    a, b = version_tuple(old), version_tuple(new)
    if a is None or b is None:
        return "ambiguous"
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return "same" if a == b else "up" if b > a else "down"


# ----------------------------------------------------------------------------------------------- Windows readers
def _reg(path, name):
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except Exception:
        return None


def read_windows():
    """The chambers as Windows reports them. Unknown values stay None: nothing is filled in."""
    from ..hardware import _q, _wmi
    w = _wmi()
    bios = (_q(w, "SELECT Manufacturer, SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS",
               ["Manufacturer", "SMBIOSBIOSVersion", "ReleaseDate"]) or [{}])[0]
    fw_type = {1: "legacy BIOS", 2: "UEFI"}.get(_reg(r"SYSTEM\CurrentControlSet\Control", "PEFirmwareType"))
    sb = _reg(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
    tpm_rows = _q(_wmi(r"root\cimv2\Security\MicrosoftTpm"), "SELECT * FROM Win32_Tpm",
                  ["IsEnabled_InitialValue", "IsActivated_InitialValue", "SpecVersion", "ManufacturerVersion"])
    tpm = None
    if tpm_rows:
        t = tpm_rows[0]
        tpm = {"present": True, "enabled": bool(t.get("IsEnabled_InitialValue")), "activated": bool(t.get("IsActivated_InitialValue")),
               "spec": (t.get("SpecVersion") or "").split(",")[0].strip(), "version": t.get("ManufacturerVersion")}
    elif w is not None:
        tpm = {"present": False}
    dg = (_q(_wmi(r"root\Microsoft\Windows\DeviceGuard"), "SELECT * FROM Win32_DeviceGuard",
             ["VirtualizationBasedSecurityStatus", "SecurityServicesRunning"]) or [None])[0]
    vbs = None
    if dg:
        running = list(dg.get("SecurityServicesRunning") or [])
        vbs = {"vbs": {0: "off", 1: "configured", 2: "running"}.get(dg.get("VirtualizationBasedSecurityStatus"), "unknown"),
               "memory_integrity": 2 in running}
    comps = {}
    for r in _q(w, "SELECT DeviceName, DriverVersion, DeviceID, DriverDate FROM Win32_PnPSignedDriver WHERE DeviceClass='FIRMWARE'",
                ["DeviceName", "DriverVersion", "DeviceID", "DriverDate"]):
        key = (r.get("DeviceID") or r.get("DeviceName") or "").upper()
        if key:
            comps[key] = {"name": r.get("DeviceName") or key, "version": r.get("DriverVersion"), "date": str(r.get("DriverDate") or "")[:8]}
    return {"firmware_type": fw_type,
            "system": {"vendor": bios.get("Manufacturer"), "version": bios.get("SMBIOSBIOSVersion"), "date": str(bios.get("ReleaseDate") or "")[:8]} if bios else None,
            "secure_boot": None if sb is None else bool(sb), "tpm": tpm, "vbs": vbs, "components": comps,
            "boots": read_boot_times()}


def read_boot_times(limit=BOOT_KEEP):
    """[(boot_end_epoch, main_path_ms, post_boot_ms)] from Diagnostics-Performance event 100 (needs admin/SYSTEM)."""
    if os.name != "nt":
        return []
    try:
        out = subprocess.run(["wevtutil", "qe", "Microsoft-Windows-Diagnostics-Performance/Operational",
                              "/q:*[System[(EventID=100)]]", f"/c:{limit}", "/rd:true", "/f:xml"],
                             capture_output=True, text=True, timeout=30, creationflags=NOWIN, encoding="utf-8", errors="ignore").stdout
    except Exception:
        return []
    return parse_boot_xml(out)


def parse_boot_xml(xml):
    rows = []
    for ev in re.findall(r"<Event[ >].*?</Event>", xml or "", re.S):
        def data(name):
            m = re.search(rf"<Data Name='{name}'>(\d+)</Data>", ev) or re.search(rf'<Data Name="{name}">(\d+)</Data>', ev)
            return int(m.group(1)) if m else None
        t = re.search(r"SystemTime=['\"]([0-9T:\-]+)", ev)
        main, post = data("MainPathBootTime"), data("BootPostBootTime")
        if main is None:
            continue
        when = None
        if t:
            try:
                when = time.mktime(time.strptime(t.group(1)[:19], "%Y-%m-%dT%H:%M:%S"))
            except ValueError:
                when = None
        rows.append((when, main, post))
    return rows


# ----------------------------------------------------------------------------------------------------- the organ
class Firmware:
    def __init__(self, store=None, reader=None):
        self.store = store or Store(ORGAN)
        self.reader = reader or read_windows
        self.state = self.store.load({})

    def check(self, now=None):
        now = now or time.time()
        cur = self.reader()
        base = self.state.get("baseline")
        events = []
        if not base:
            self.state["baseline"] = _strip(cur)
            self.state["learned"] = now
        else:
            events = self.diff(base, cur, now)
        events += self.boot_note(cur.get("boots") or [], now)
        self.state.update(current=_strip(cur), checked=now, findings=[e for e in events if e["severity"] != "info"][-20:],
                          chambers=self.chambers(cur, base or cur))
        self.store.save(self.state)
        return events

    def approve(self):
        """Owner accepts the current generation (e.g. after a firmware update they installed)."""
        if self.state.get("current"):
            self.state["baseline"] = self.state["current"]
            self.state["findings"] = []
            self.store.save(self.state)
        return True

    @staticmethod
    def diff(base, cur, now):
        ev = []
        def add(sev, title, detail, subject):
            ev.append(event(ORGAN, sev, title, detail, subject, now))
        if base.get("firmware_type") and cur.get("firmware_type") and base["firmware_type"] != cur["firmware_type"]:
            add("high", "Firmware mode changed", f"{base['firmware_type']} -> {cur['firmware_type']}", "firmware:type")
        bs, cs = base.get("system") or {}, cur.get("system") or {}
        if bs.get("version") and cs.get("version"):
            how = compare_versions(bs["version"], cs["version"])
            if how == "up":
                add("info", "System firmware advanced a generation", f"{bs['version']} -> {cs['version']} ({cs.get('date') or 'date unknown'}). If you installed a firmware update, approve it.", "firmware:system")
            elif how == "down":
                add("high", "System firmware was rolled back", f"{bs['version']} -> {cs['version']}. An older firmware can reopen holes the newer one closed. If you didn't do this, reinstall the latest firmware from the maker.", "firmware:system")
            elif how == "ambiguous":
                add("medium", "System firmware changed to a version that can't be compared", f"{bs['version']} -> {cs['version']}. It is not guessed to be newer or older; check the maker's release list.", "firmware:system")
        if base.get("secure_boot") is True and cur.get("secure_boot") is False:
            add("high", "Secure Boot was turned off", "The firmware no longer checks what starts before Windows. Turn it back on in the firmware settings.", "firmware:secureboot")
        bt, ct = base.get("tpm") or {}, cur.get("tpm") or {}
        if bt.get("present") and ct and not ct.get("present"):
            add("high", "The TPM disappeared", "The security chip that holds BitLocker and Windows Hello keys is no longer reported.", "firmware:tpm")
        elif bt.get("enabled") and ct.get("present") and not ct.get("enabled"):
            add("high", "The TPM was disabled", "Turn it back on in the firmware settings.", "firmware:tpm")
        elif bt.get("version") and ct.get("version") and compare_versions(bt["version"], ct["version"]) == "down":
            add("medium", "TPM firmware went back to an older version", f"{bt['version']} -> {ct['version']}", "firmware:tpm")
        bv, cv = base.get("vbs") or {}, cur.get("vbs") or {}
        if bv.get("memory_integrity") and cv and not cv.get("memory_integrity"):
            add("medium", "Memory integrity stopped running", "Windows' hypervisor protection for the kernel is off now.", "firmware:vbs")
        bc, cc = base.get("components") or {}, cur.get("components") or {}
        for k, c in cc.items():
            if k not in bc:
                add("medium", f"Unknown firmware component: {c.get('name')}", f"version {c.get('version') or 'unknown'}; it wasn't in the approved boot chain.", f"firmware:{k}")
                continue
            how = compare_versions(bc[k].get("version"), c.get("version"))
            if how == "down":
                add("high", f"{c.get('name')} firmware rolled back", f"{bc[k].get('version')} -> {c.get('version')}", f"firmware:{k}")
            elif how == "ambiguous":
                add("medium", f"{c.get('name')} firmware changed (not comparable)", f"{bc[k].get('version')} -> {c.get('version')}", f"firmware:{k}")
            elif how == "up":
                add("info", f"{c.get('name')} firmware advanced", f"{bc[k].get('version')} -> {c.get('version')}", f"firmware:{k}")
        for k, c in bc.items():
            if k not in cc:
                add("low", f"Firmware component no longer reported: {c.get('name')}", "Unplugged dock or removed device, or Windows stopped tracking it.", f"firmware:{k}")
        return ev

    def boot_note(self, boots, now):
        seen = self.state.setdefault("boots", [])
        known = {b[0] for b in seen}
        for b in boots:
            if b[0] is not None and b[0] not in known:
                seen.append(list(b))
        seen.sort(key=lambda b: b[0] or 0)
        del seen[:-BOOT_KEEP]
        if len(seen) < 6:
            return []
        last, hist = seen[-1], [b[1] for b in seen[:-1]]
        m, d = median(hist), mad(hist)
        if self.state.get("boot_flagged") == last[0]:
            return []
        if last[1] > m + 4 * max(d, 1) and last[1] > 1.5 * m:
            self.state["boot_flagged"] = last[0]
            return [event(ORGAN, "low", "The last start-up was unusually slow",
                          f"{last[1] / 1000:.1f} s against a usual {m / 1000:.1f} s. A failing disk or something loading before Windows can do this.",
                          "firmware:boot", now)]
        return []

    @staticmethod
    def chambers(cur, base):
        sysm = cur.get("system") or {}
        tpm = cur.get("tpm") or {}
        vbs = cur.get("vbs") or {}
        def st(v, good, bad):
            return "unknown" if v is None else good if v else bad
        rows = [("Firmware mode", cur.get("firmware_type") or "unknown", "ok" if cur.get("firmware_type") == "UEFI" else "unknown" if not cur.get("firmware_type") else "weak"),
                ("System firmware", " ".join(x for x in (sysm.get("vendor"), sysm.get("version"), sysm.get("date")) if x) or "unknown", "ok" if sysm.get("version") else "unknown"),
                ("Secure Boot", {True: "on", False: "off", None: "unknown"}[cur.get("secure_boot")], st(cur.get("secure_boot"), "ok", "weak")),
                ("TPM", "unknown" if not tpm else f"TPM {tpm.get('spec') or '?'} {'enabled' if tpm.get('enabled') else 'disabled'}" if tpm.get("present") else "none",
                 "unknown" if not tpm else "ok" if tpm.get("enabled") else "weak"),
                ("Memory integrity", "unknown" if not vbs else "running" if vbs.get("memory_integrity") else "off", st(vbs.get("memory_integrity") if vbs else None, "ok", "weak"))]
        out = [{"name": n, "value": v, "status": s} for n, v, s in rows]
        for k, c in sorted((cur.get("components") or {}).items(), key=lambda kv: kv[1].get("name") or ""):
            was = (base.get("components") or {}).get(k)
            how = compare_versions(was.get("version"), c.get("version")) if was else "new"
            status = {"same": "ok", "up": "changed", "down": "weak"}.get(how, "unknown")
            out.append({"name": c.get("name"), "value": c.get("version") or "unknown", "status": status})
        return out


def _strip(cur):
    return {k: v for k, v in cur.items() if k != "boots"}
