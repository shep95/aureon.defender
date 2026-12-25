"""Port treaties: every physical device gets an agreement about what it may be (Volume III A261-A270 Honeybee
"one-touch treaty, default to read only"; Project 74 165-190).

Identity
  strong   VID:PID:serial when the device has a real serial (Windows' instance id has no '&')
  weak     VID:PID@port otherwise; a weak grant stays on its port (Nautilus Prime 189), and two identical
           accessories stay ambiguous instead of being merged (Barnacle 177, Scarab 165)
Workflow
  learn     the first run trusts what is plugged in now
  observed  a new device: roles recorded, nothing trusted
  breach    a known device reports a role it never had (Lamprey 173): high
  charge    something that looks like a charger or cable offers data roles (Porcupinefish 166, Anglerfish 168): high
  approve   one role at a time (Abalone 184), only for a device plugged in now
  trial     a grant that expires by itself (Sea Anemone 190)
  revoke    always allowed
"""
import re
import time

from ._base import Store, event

ORGAN = "treaty"
DATA_ROLES = {"storage", "keyboard", "pointer", "network", "camera", "audio", "serial", "smartcard", "biometric", "debug"}
LOUD = {"keyboard", "network", "debug"}
CHARGER_WORDS = re.compile(r"charg|power ?bank|powerbank|battery pack|\bcable\b|adapter|\bpd\b|power delivery", re.I)
CLASS_ROLE = [(r"^(DiskDrive|USBSTOR|WPD|Volume)$", "storage"), (r"^(Keyboard|HIDClass)$", "keyboard"), (r"^Mouse$", "pointer"),
              (r"^Net$", "network"), (r"^(Camera|Image)$", "camera"), (r"^(MEDIA|AudioEndpoint)$", "audio"), (r"^Ports$", "serial"),
              (r"^SmartCardReader$", "smartcard"), (r"^Biometric$", "biometric"), (r"^AndroidUsbDeviceClass$", "debug")]


def roles_of(classes):
    out = set()
    for c in classes:
        for pat, role in CLASS_ROLE:
            if re.search(pat, c or "", re.I):
                out.add(role)
    return out


def identity(dev):
    """(key, strength). dev: {vid, pid, serial, port}."""
    vid, pid = (dev.get("vid") or "????").upper(), (dev.get("pid") or "????").upper()
    serial = dev.get("serial") or ""
    if serial and "&" not in serial:
        return f"{vid}:{pid}:{serial.upper()}", "strong"
    return f"{vid}:{pid}@{dev.get('port') or '?'}", "weak"


def parse_usb_id(dev_id):
    m = re.match(r"USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})(?:&[^\\]*)?\\(.+)$", dev_id or "", re.I)
    return (m.group(1).upper(), m.group(2).upper(), m.group(3)) if m else (None, None, None)


def read_windows():
    """[{name, vid, pid, serial, port, roles}] for physical USB devices, grouped by ContainerID."""
    import winreg
    from ..devices import ENUM, present_ids
    groups = {}
    for dev_id in present_ids():
        if not dev_id.upper().startswith(("USB\\", "USBSTOR\\", "HID\\", "SWD\\WPDBUSENUM")):
            continue
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ENUM + "\\" + dev_id) as k:
                def v(n):
                    try:
                        return winreg.QueryValueEx(k, n)[0]
                    except OSError:
                        return None
                cont, cls, loc = v("ContainerID"), v("Class"), v("LocationInformation")
                name = str(v("FriendlyName") or v("DeviceDesc") or dev_id).split(";")[-1]
        except OSError:
            continue
        if not cont or cont.lower() == "{00000000-0000-0000-ffff-ffffffffffff}":
            continue
        g = groups.setdefault(cont, {"classes": [], "name": None, "vid": None, "pid": None, "serial": None, "port": None})
        g["classes"].append(cls)
        vid, pid, serial = parse_usb_id(dev_id)
        if vid and g["vid"] is None:
            g.update(vid=vid, pid=pid, serial=serial, name=name)
            m = re.search(r"Port_#(\d+)\.Hub_#(\d+)", loc or "")
            g["port"] = f"hub{int(m.group(2))}-port{int(m.group(1))}" if m else (loc or None)
    out = []
    for g in groups.values():
        if g["vid"]:
            out.append({"name": g["name"], "vid": g["vid"], "pid": g["pid"], "serial": g["serial"], "port": g["port"],
                        "roles": sorted(roles_of(g["classes"]))})
    return out


class Treaty:
    def __init__(self, store=None, reader=None):
        self.store = store or Store(ORGAN)
        self.reader = reader or read_windows
        self.state = self.store.load({})
        self.state.setdefault("treaties", {})
        self.present = {}

    # ---------------------------------------------------------------- the owner's controls
    def approve(self, key, role, now=None, minutes=None):
        """Grant one role (or "all" observed roles) to a device that is plugged in now. Returns False otherwise."""
        now = now or time.time()
        t = self.state["treaties"].get(key)
        if not t or key not in self.present:
            return False
        roles = set(t.get("seen", [])) if role == "all" else {role}
        if not roles <= DATA_ROLES | {"power"}:
            return False
        grants = t.setdefault("grants", {})
        for r in roles:
            grants[r] = {"at": now, "until": now + minutes * 60 if minutes else None}
        t["status"] = "trial" if minutes else "approved"
        self.store.save(self.state)
        return True

    def revoke(self, key, role="all"):
        t = self.state["treaties"].get(key)
        if not t:
            return False
        if role == "all":
            t["grants"] = {}
        else:
            t.get("grants", {}).pop(role, None)
        t["status"] = "observed" if not t.get("grants") else t.get("status", "approved")
        self.store.save(self.state)
        return True

    def reset_to_observed(self, keys):
        for k in keys:
            t = self.state["treaties"].get(k)
            if t:
                t["grants"], t["status"] = {}, "observed"
        self.store.save(self.state)

    # ---------------------------------------------------------------- the check
    def tick(self, now=None, devices=None):
        now = now or time.time()
        devices = self.reader() if devices is None else devices
        learning = not self.state.get("learned")
        tre = self.state["treaties"]
        events = []
        self.present = {}
        serials = {}
        for d in devices:
            key, strength = identity(d)
            roles = set(d.get("roles") or []) & DATA_ROLES
            self.present[key] = d
            if strength == "strong":
                serials.setdefault(d.get("serial", "").upper(), set()).add(f"{d.get('vid')}:{d.get('pid')}")
            t = tre.get(key)
            if t is None:
                t = tre[key] = {"name": d.get("name"), "strength": strength, "first": now, "seen": sorted(roles),
                                "grants": {r: {"at": now, "until": None} for r in roles} if learning else {},
                                "status": "approved" if learning else "observed", "port": d.get("port")}
                if not learning:
                    events += self._new_device(key, t, d, roles, strength, now)
            else:
                new_roles = roles - set(t.get("seen", []))
                if new_roles:
                    t["seen"] = sorted(set(t.get("seen", [])) | new_roles)
                    if t.get("grants"):
                        events.append(event(ORGAN, "high", f"{d.get('name')} now says it is also: {', '.join(sorted(new_roles))}",
                                            f"Its treaty allows {', '.join(sorted(t['grants'])) or 'nothing yet'}. Devices that change what they are after you trusted them are how BadUSB attacks work. Unplug it unless you expected this.",
                                            f"usb:{key}", now, device=key))
            t["last"] = now
            events += self._charge_check(key, t, d, roles, now)
            # grants that cover only some roles: the rest stays outside the treaty
            ungranted = roles - set(t.get("grants", {}))
            t["outside"] = sorted(ungranted)
        for serial, ids in serials.items():
            if len(ids) > 1 and serial:
                events.append(event(ORGAN, "medium", "Two different device models share one serial number",
                                    f"{', '.join(sorted(ids))} both report serial {serial}. Real devices don't; cloned or counterfeit ones do.",
                                    f"usb-serial:{serial}", now))
        events += self._expire(now)
        if learning:
            self.state["learned"] = now
        self.state["checked"] = now
        self.store.save(self.state)
        return events

    def _new_device(self, key, t, d, roles, strength, now):
        ev = []
        name = d.get("name") or key
        if strength == "weak":
            twins = [k for k, o in self.state["treaties"].items() if k != key and k.split("@")[0] == key.split("@")[0]]
            granted = [k for k in twins if self.state["treaties"][k].get("grants")]
            if granted:
                prev = set().union(*(set(self.state["treaties"][k]["grants"]) for k in granted))
                extra = roles - prev
                if extra:
                    ev.append(event(ORGAN, "high", f"{name} on a new port asks for more than before: {', '.join(sorted(extra))}",
                                    "It has no serial number, so it can't be proven to be the device you approved.", f"usb:{key}", now, device=key))
                else:
                    ev.append(event(ORGAN, "low", f"{name} moved to another port",
                                    "Probably the same device, but it has no serial number, so the earlier approval stays on its old port. Approve it here if it is yours.",
                                    f"usb:{key}", now, device=key))
                return ev
        sev = "medium" if roles & LOUD else "low" if roles else "info"
        if roles & LOUD and len(roles) > 1:
            sev = "high"
        ev.append(event(ORGAN, sev, f"New device under observation: {name}",
                        f"It says it can be: {', '.join(sorted(roles)) or 'power only'}. Nothing is trusted until you approve a role.",
                        f"usb:{key}", now, device=key))
        return ev

    def _charge_check(self, key, t, d, roles, now):
        if not CHARGER_WORDS.search(d.get("name") or "") or not roles or t.get("charge_warned"):
            return []
        t["charge_warned"] = now
        return [event(ORGAN, "high", f"{d.get('name')} looks like a charger but offers data: {', '.join(sorted(roles))}",
                      "A charger or cable only needs power. Use a charge-only port or a USB data blocker, and unplug it if you didn't expect this.",
                      f"usb:{key}", now, device=key)]

    def _expire(self, now):
        ev = []
        for key, t in self.state["treaties"].items():
            gone = [r for r, g in t.get("grants", {}).items() if g.get("until") and g["until"] <= now]
            for r in gone:
                t["grants"].pop(r, None)
            if gone:
                t["status"] = "observed" if not t["grants"] else t["status"]
                ev.append(event(ORGAN, "info", f"Trial ended for {t.get('name') or key}", f"roles back under observation: {', '.join(sorted(gone))}", f"usb:{key}", now, device=key))
        return ev

    def summary(self):
        rows = []
        for key, t in sorted(self.state["treaties"].items(), key=lambda kv: -(kv[1].get("last") or 0)):
            rows.append({"key": key, "name": t.get("name"), "strength": t.get("strength"), "status": t.get("status"),
                         "roles": t.get("seen", []), "granted": sorted(t.get("grants", {})), "outside": t.get("outside", []),
                         "trial_until": max([g["until"] for g in t.get("grants", {}).values() if g.get("until")], default=None),
                         "present": key in self.present, "last": t.get("last")})
        return rows[:60]
