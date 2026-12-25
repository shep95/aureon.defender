"""The hardware organism: nine organs built from the Aureon research books (see windows/HARDWARE_ORGANISM.md).

  firmware    boot chambers and firmware generations          every 6 hours
  treaty      a separate agreement for every port and role     every 3 seconds
  dormouse    what changed while the PC slept                  every 3 seconds
  nociceptor  hardware pain, ranked by persistence             thermal every minute, event logs every 30 minutes
  currents    silent currents on every adapter, changed router every minute, router every 30 minutes
  witness     the council that fuses signs into incidents
  chronos     the ordered story, with gaps marked
  weather     one glance per domain; missing data is fog
  hades       the synthetic paired-trial lab (gain gate)

Body ties them together for the engine: it runs each organ, keeps when each one last sampled, and builds the summary
the dashboard shows (status.json "organs").
"""
import time

from ._base import Store
from .chronos import origin, story
from .weather import forecast, overall
from .witness import decide, fuse

__all__ = ["Body", "decide", "fuse"]
KEEP_EVENTS = 300


class Body:
    def __init__(self, root=None, readers=None):
        from .currents import Currents
        from .dormouse import Dormouse
        from .firmware import Firmware
        from .nociceptor import Nociceptor
        from .treaty import Treaty
        r = readers or {}
        self.memory = Store("body", root)
        self.mem = self.memory.load({})
        self.mem.setdefault("events", [])
        self.mem.setdefault("samples", {})
        self.firmware = Firmware(Store("firmware", root), reader=r.get("firmware"))
        self.treaty = Treaty(Store("treaty", root), reader=r.get("treaty"))
        self.dormouse = Dormouse(Store("dormouse", root), present=r.get("present") or _present, describe=r.get("describe") or _describe)
        self.pain = Nociceptor(Store("nociceptor", root), events_reader=r.get("pain_events"), temps_reader=r.get("temps"),
                               exhaustion_reader=r.get("exhaustion"))
        self.currents = Currents(Store("currents", root), counters=r.get("counters"), gateway=r.get("gateway"))
        self._dirty = False

    # ------------------------------------------------------------------ schedules (the engine calls these)
    def fast(self, now=None):
        now = now or time.time()
        ev, audit = self.dormouse.tick(now)
        if audit and audit["fresh_approval"]:
            # devices that can type or reach the network and came during sleep need fresh approval
            woke = {_vidpid(i) for i in audit["fresh_approval"]} - {""}
            keys = [k for k in self.treaty.state["treaties"] if k[:9] in woke]      # treaty keys start with VID:PID
            if keys:
                self.treaty.reset_to_observed(keys)
        ev += self.treaty.tick(now)
        return self._record(ev, now, "dormouse", "treaty")

    def minute(self, now=None):
        now = now or time.time()
        ev = self.currents.tick(now) + self.pain.sample_temps(now)
        return self._record(ev, now, "currents")

    def deep(self, now=None):
        now = now or time.time()
        ev = self.pain.sample_deep(now) + self.currents.check_gateway(now)
        return self._record(ev, now, "nociceptor")

    def check_firmware(self, now=None):
        now = now or time.time()
        return self._record(self.firmware.check(now), now, "firmware")

    def lab(self):
        from .hades import run_all
        self.mem["lab"] = run_all()
        self.memory.save(self.mem)
        return self.mem["lab"]

    # ------------------------------------------------------------------ owner requests (from the dashboard inbox)
    def request(self, req):
        kind = req.get("action")
        if kind == "approve":
            ok = self.treaty.approve(str(req.get("device", "")), str(req.get("role", "all")), minutes=_minutes(req.get("minutes")))
        elif kind == "revoke":
            ok = self.treaty.revoke(str(req.get("device", "")), str(req.get("role", "all")))
        elif kind == "approve_firmware":
            ok = self.firmware.approve()
        elif kind == "lab":
            ok = bool(self.lab())
        else:
            ok = False
        return ok

    # ------------------------------------------------------------------ memory
    def _record(self, events, now, *organs):
        for o in organs:
            s = self.mem["samples"].setdefault(o, [])
            if not s or now - s[-1] >= 30 or events:          # fast organs: one sample mark per 30 s is enough
                s.append(now)
                del s[:-200]
                self._dirty = True
        if events:
            self.mem["events"].extend(events)
            del self.mem["events"][:-KEEP_EVENTS]
            self._dirty = True
        if self._dirty and (events or now - self.mem.get("saved", 0) > 60):
            self.mem["saved"] = now
            self.memory.save(self.mem)
            self._dirty = False
        return events

    def summary(self, now=None):
        now = now or time.time()
        evs = self.mem["events"]
        day = [e for e in evs if now - e.get("at", 0) < 86400]
        def sev(organ):
            return [e["severity"] for e in day if e.get("organ") == organ]
        pain_q = self.pain.queue()
        fstate = self.firmware.state
        domains = {
            "firmware": {"checked": fstate.get("checked"), "findings": [f["severity"] for f in fstate.get("findings", [])]},
            "ports": {"checked": self.treaty.state.get("checked"), "findings": sev("treaty")},
            "sleep": {"checked": self.dormouse.state.get("last_t"), "findings": sev("dormouse")},
            "pain": {"checked": self.pain.state.get("deep_checked"), "findings": [p["severity"] for p in pain_q]},
            "currents": {"checked": self.currents.state.get("checked"), "findings": sev("currents")},
        }
        fc = forecast(domains, now)
        incidents = [i for i in fuse(day) if len(i["sources"]) >= 2][:8]
        for i in incidents:
            i["origin"] = origin(i["subject"], evs, self.mem["samples"])
        return {"t": now, "weather": fc, "overall": overall(fc), "pain": pain_q[:12],
                "chambers": fstate.get("chambers", []), "firmware_findings": fstate.get("findings", []),
                "treaties": self.treaty.summary(), "currents": self.currents.summary(),
                "sleep": self.dormouse.state.get("audits", [])[-5:], "incidents": incidents,
                "story": story(day[-60:], {k: [t for t in v if now - t < 86400] for k, v in self.mem["samples"].items()}, now)[-40:],
                "lab": self.mem.get("lab")}


def _minutes(v):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return None
    return v if 1 <= v <= 24 * 60 else None


def _vidpid(dev_id):
    import re
    m = re.search(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", dev_id or "", re.I)
    return f"{m.group(1).upper()}:{m.group(2).upper()}" if m else ""


def _present():
    from ..devices import present_ids
    return present_ids()


def _describe(i):
    from ..devices import describe
    return describe(i)
