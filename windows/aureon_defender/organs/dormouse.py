"""What changed while the PC slept (Volume III A301-A320 Dormouse suspend snapshots: "rebind supported devices",
"request fresh approval").

The present device ids are snapshotted on every fast tick. A gap of more than 90 s between ticks means the PC was
asleep (or the engine was frozen). Then:
  appeared during the gap                      medium
  appeared, and it can type or reach the network  high, and its port treaty goes back to "observed"
  disappeared during the gap                   info
Plugs while the PC is awake stay with the device timeline, so nothing is reported twice.
"""
import time

from ._base import Store, event

ORGAN = "dormouse"
GAP = 90
LOUD = ("KEYBOARD", "HID\\", "NET", "ANDROIDUSB")


def loud(dev_id, cls=""):
    u = (dev_id or "").upper() + " " + (cls or "").upper()
    return any(w in u for w in LOUD)


class Dormouse:
    def __init__(self, store=None, present=None, describe=None):
        self.store = store or Store(ORGAN)
        self.present = present
        self.describe = describe or (lambda i: {"name": i, "category": ""})
        self.state = self.store.load({})
        self.state.setdefault("audits", [])
        self.last_t, self.last_ids = self.state.get("last_t"), set(self.state.get("last_ids", []))

    def tick(self, now=None, ids=None):
        now = time.time() if now is None else now
        ids = set(self.present() if ids is None else ids)
        events, audit = [], None
        if self.last_t is not None and now - self.last_t > GAP:
            came, went = sorted(ids - self.last_ids), sorted(self.last_ids - ids)
            audit = {"slept_from": self.last_t, "woke": now, "appeared": [], "disappeared": [], "fresh_approval": []}
            for i in came:
                d = self.describe(i)
                hot = loud(i, d.get("category"))
                audit["appeared"].append({"id": i, "name": d.get("name"), "loud": hot})
                if hot:
                    audit["fresh_approval"].append(i)
                events.append(event(ORGAN, "high" if hot else "medium", f"Plugged in while this PC was asleep or off: {d.get('name') or i}",
                                    ("It can type or reach the network, so it needs your approval again. " if hot else "")
                                    + f"Unwatched for {round((now - self.last_t) / 60)} min. If nobody you know did this, unplug it.",
                                    f"dev:{i}", now, device=i))
            for i in went:
                d = self.describe(i)
                audit["disappeared"].append({"id": i, "name": d.get("name")})
                events.append(event(ORGAN, "info", f"Removed while this PC was asleep or off: {d.get('name') or i}", "", f"dev:{i}", now, device=i))
            self.state["audits"].append(audit)
            del self.state["audits"][:-20]
        moved = ids != self.last_ids
        self.last_t, self.last_ids = now, ids
        # disk writes only when something changed or once a minute (this runs every 3 seconds)
        if moved or audit or now - self.state.get("saved", 0) > 60:
            self.state.update(last_t=now, last_ids=sorted(ids), saved=now)
            self.store.save(self.state)
        return events, audit
