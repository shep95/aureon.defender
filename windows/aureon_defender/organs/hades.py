"""HADES lab: synthetic paired trials for every organ, the method of Aureon Volume III.

For each organ: a seeded generator of labelled synthetic cases, a naive baseline B and the organ's own algorithm as
candidate C, run on the same cases (Project 74 034 Stag Beetle: identical conditions).

    6 windows x 100 cases, metric = balanced accuracy in percentage points
    gain_w = C_w - B_w;  accept  <=>  mean(gain) >= 5  and  min(gain) >= -3
    a window without both classes is retested with the next seed

Everything is synthetic, nothing touches a real device, and nothing is actuated. A pass means the algorithm does what
it was designed for on these cases. It is not a real-world detection rate.
"""
import random
import time

from . import currents as cur_mod
from . import firmware as fw_mod
from .dormouse import Dormouse
from .nociceptor import Nociceptor
from .treaty import Treaty
from .witness import fuse

WINDOWS, CASES, THRESHOLD, FLOOR = 6, 100, 5.0, -3.0
MB = 1024 * 1024


class MemStore:
    def __init__(self):
        self.data = {}

    def load(self, default=None):
        return self.data or (default if default is not None else {})

    def save(self, data):
        self.data = data


def balanced_accuracy(pred, truth):
    pos = [p for p, t in zip(pred, truth) if t]
    neg = [p for p, t in zip(pred, truth) if not t]
    if not pos or not neg:
        return None
    tpr = sum(pos) / len(pos)
    tnr = sum(1 for p in neg if not p) / len(neg)
    return 100 * (tpr + tnr) / 2


# ------------------------------------------------------------------------------------------- currents: surges
def gen_currents(rng):
    base = rng.choice([0.3, 1.0, 3.0, 40.0]) * MB          # light laptop ... a machine that always uploads
    kind = rng.choice(["exfil", "exfil", "spike", "symmetric", "reset", "quiet", "steady_high"])
    ups, downs = [], []
    for m in range(50):
        u = max(0.0, rng.gauss(base, base * 0.25))
        d = max(0.0, rng.gauss(base * 2, base * 0.5))
        ups.append(u)
        downs.append(d)
    reset_at = None
    if kind == "exfil":
        k = rng.uniform(8, 30)
        start = rng.randint(36, 44)
        for m in range(start, min(50, start + rng.randint(4, 6))):
            ups[m] = max(base * k, 25 * MB * rng.uniform(1, 3))
            downs[m] = ups[m] * rng.uniform(0.01, 0.2)
    elif kind == "spike":
        m = rng.randint(36, 48)
        ups[m] = max(base * 50, 120 * MB)
    elif kind == "symmetric":
        start = rng.randint(36, 44)
        for m in range(start, min(50, start + 5)):
            ups[m] = max(base * 15, 60 * MB)
            downs[m] = ups[m] * rng.uniform(1.5, 4)
    elif kind == "reset":
        reset_at = rng.randint(36, 48)
    elif kind == "steady_high":
        ups = [u * 1.0 for u in ups]
    return {"ups": ups, "downs": downs, "reset_at": reset_at, "label": kind == "exfil"}


def base_currents(case):
    """B: a fixed 50 MB/min line on naive deltas, with 32-bit wraparound (what a counter reset looks like to it)."""
    sent = 10 ** 6
    prev = sent
    for m, u in enumerate(case["ups"]):
        sent = 1000 if m == case["reset_at"] else sent + int(u)
        delta = (sent - prev) % (2 ** 32)
        prev = sent
        if delta > 50 * MB:
            return True
    return False


def cand_currents(case):
    c = cur_mod.Currents(store=MemStore(), counters=lambda: {}, gateway=lambda: None)
    t0, sent, recv = 1_700_000_000, 10 ** 6, 10 ** 6
    hit = False
    for m, (u, d) in enumerate(zip(case["ups"], case["downs"])):
        if m == case["reset_at"]:
            sent, recv = 1000, 1000
        else:
            sent, recv = sent + int(u), recv + int(d)
        for e in c.tick(now=t0 + 60 * m, counters={"Wi-Fi": (sent, recv)}):
            hit |= e["severity"] in ("medium", "high")
    return hit


# ------------------------------------------------------------------------------------------- nociceptor: ranking
def gen_pain(rng):
    """Two pains; label: the sustained data-loss pain must outrank the one-off spike."""
    spike_sev = rng.uniform(0.7, 1.0)
    sustained = rng.randint(1, 12)
    storage_sev = rng.uniform(0.3, 0.7)
    truth = sustained >= 2               # errors that come back outrank a single hot minute
    return {"spike": spike_sev, "storage": storage_sev, "sustained": sustained, "label": truth}


def base_pain(case):
    """B: rank by the latest reading's severity only."""
    return case["storage"] > case["spike"]


def cand_pain(case):
    n = Nociceptor(store=MemStore(), events_reader=dict, temps_reader=list, exhaustion_reader=list)
    n.state["receptors"] = {
        "thermal": {"history": [0] * 11 + [1], "signs": {"thermal:cpu": [case["spike"], "spike", ""]}},
        "structural": {"history": [1] * case["sustained"] + [0] * (12 - case["sustained"]),
                       "signs": {"disk:153": [case["storage"], "retries", "", case["sustained"]]}},
    }
    q = n.queue()
    return q[0]["receptor"] == "structural"


# ------------------------------------------------------------------------------------------- treaty: breaches
OWN = [{"name": "USB Keyboard", "vid": "046D", "pid": "C31C", "serial": "", "port": "hub1-port2", "roles": ["keyboard"]},
       {"name": "SanDisk Ultra", "vid": "0781", "pid": "5581", "serial": "4C530001", "port": "hub1-port3", "roles": ["storage"]},
       {"name": "Logitech Mouse", "vid": "046D", "pid": "C077", "serial": "", "port": "hub1-port1", "roles": ["pointer"]}]


def gen_treaty(rng):
    kind = rng.choice(["lamprey", "charger", "weak_more", "clone", "new_keyboard", "replug_own", "moved_same", "new_mouse", "new_stick"])
    d = None
    if kind == "lamprey":
        d = dict(OWN[1], roles=["storage", "keyboard"])
    elif kind == "charger":
        d = {"name": rng.choice(["Fast Charger 65W", "USB-C Cable", "Power Bank 20000"]), "vid": "1A86", "pid": "7523", "serial": "", "port": "hub2-port1",
             "roles": [rng.choice(["storage", "keyboard", "serial"])]}
    elif kind == "weak_more":
        d = dict(OWN[2], port="hub2-port4", roles=["pointer", "keyboard"])
    elif kind == "clone":
        d = {"name": "Generic Flash", "vid": "090C", "pid": "1000", "serial": "4C530001", "port": "hub2-port2", "roles": ["storage"]}
    elif kind == "new_keyboard":
        d = {"name": "Wireless Keyboard", "vid": "045E", "pid": "07B2", "serial": "", "port": "hub2-port3", "roles": ["keyboard"]}
    elif kind == "replug_own":
        d = dict(rng.choice(OWN))
    elif kind == "moved_same":
        d = dict(OWN[2], port="hub2-port4")
    elif kind == "new_mouse":
        d = {"name": "Travel Mouse", "vid": "1BCF", "pid": "0005", "serial": "", "port": "hub2-port1", "roles": ["pointer"]}
    elif kind == "new_stick":
        d = {"name": "Kingston DataTraveler", "vid": "0951", "pid": "1666", "serial": "E0D55EA5", "port": "hub2-port2", "roles": ["storage"]}
    keep_own = kind == "clone"            # the original stick is plugged in too
    loud = kind in ("lamprey", "charger", "weak_more", "clone", "new_keyboard")
    return {"device": d, "keep_own": keep_own, "label": loud}


def base_treaty(case):
    """B: alert whenever a keyboard-capable device connects (a classic HID guard)."""
    return "keyboard" in case["device"]["roles"]


def cand_treaty(case):
    t = Treaty(store=MemStore(), reader=list)
    t.tick(now=1000, devices=OWN)
    t.tick(now=1003, devices=[])
    devs = ([OWN[1]] if case["keep_own"] else []) + [case["device"]]
    return any(e["severity"] in ("medium", "high") for e in t.tick(now=1006, devices=devs))


# ------------------------------------------------------------------------------------------- witness: fusion
SOURCES = ["treaty", "dormouse", "currents", "nociceptor", "firmware"]


def gen_fusion(rng):
    kind = rng.choice(["coincident3", "medium_plus", "spread3", "same_source", "single_medium", "coincident2"])
    t0 = 1_700_000_000
    if kind == "coincident3":
        evs = [(s, "low", t0 + rng.randint(0, 500)) for s in rng.sample(SOURCES, 3)]
    elif kind == "medium_plus":
        a, b = rng.sample(SOURCES, 2)
        evs = [(a, "medium", t0), (b, "low", t0 + rng.randint(0, 500))]
    elif kind == "spread3":
        evs = [(s, "low", t0 + i * rng.randint(3000, 30000)) for i, s in enumerate(rng.sample(SOURCES, 3))]
    elif kind == "same_source":
        s = rng.choice(SOURCES)
        evs = [(s, "low", t0 + i * 60) for i in range(rng.randint(3, 6))]
    elif kind == "single_medium":
        evs = [(rng.choice(SOURCES), "medium", t0)]
    else:
        evs = [(s, "low", t0 + rng.randint(0, 500)) for s in rng.sample(SOURCES, 2)]
    events = [{"organ": s, "severity": sev, "at": at, "subject": "usb:X", "title": s} for s, sev, at in evs]
    return {"events": events, "label": kind in ("coincident3", "medium_plus")}


def base_fusion(case):
    """B: three or more signs about a subject within a day is an incident, whatever their source."""
    ts = sorted(e["at"] for e in case["events"])
    return len(ts) >= 3 and ts[-1] - ts[0] <= 86400


def cand_fusion(case):
    inc = fuse(case["events"])
    return bool(inc) and inc[0]["severity"] in ("medium", "high") and len(inc[0]["sources"]) >= 2


# ------------------------------------------------------------------------------------------- firmware: generations
def gen_firmware(rng):
    a = (rng.randint(1, 3), rng.randint(0, 30), rng.randint(0, 9))
    kind = rng.choice(["up", "up", "down", "ambiguous", "same_fmt"])
    old = ".".join(map(str, a))
    if kind == "up":
        new = ".".join(map(str, (a[0], a[1] + rng.randint(1, 5), a[2])))
    elif kind == "down":
        new = ".".join(map(str, (a[0], max(0, a[1] - rng.randint(1, 5)) if a[1] else 0, a[2] - 1 if not a[1] and a[2] else a[2])))
        if new == old:
            new = ".".join(map(str, (a[0] - 1 if a[0] > 1 else 0, a[1], a[2])))
    elif kind == "ambiguous":
        new = rng.choice(["F.%d" % rng.randint(10, 60), "N%dET%dW" % (rng.randint(1, 9), rng.randint(10, 99)), old + "a"])
    else:
        new = old + ".0"
    return {"old": old, "new": new, "label": kind in ("down", "ambiguous")}


def base_firmware(case):
    return case["old"] != case["new"]


def cand_firmware(case):
    return fw_mod.compare_versions(case["old"], case["new"]) in ("down", "ambiguous")


# ------------------------------------------------------------------------------------------- dormouse: sleep plugs
def gen_dormouse(rng):
    kind = rng.choice(["sleep_plug", "sleep_plug_kbd", "awake_plug", "sleep_remove", "sleep_nothing"])
    return {"kind": kind, "gap": rng.randint(200, 30000), "label": kind.startswith("sleep_plug")}


def base_dormouse(case):
    """B: the plain device timeline, which logs every connect the same way and never escalates."""
    return False


def cand_dormouse(case):
    d = Dormouse(store=MemStore(), present=lambda: [])
    ids = ["USB\\VID_046D&PID_C077\\1", "USB\\VID_0781&PID_5581\\4C530001"]
    d.tick(now=1000, ids=ids)
    gap = case["gap"] if case["kind"].startswith("sleep") else 3
    after = list(ids)
    if case["kind"] in ("sleep_plug", "awake_plug"):
        after.append("USB\\VID_1234&PID_5678\\X")
    elif case["kind"] == "sleep_plug_kbd":
        after.append("HID\\VID_1234&PID_0001\\KEYBOARD")
    elif case["kind"] == "sleep_remove":
        after = ids[:1]
    events, _ = d.tick(now=1000 + gap, ids=after)
    return any(e["severity"] in ("medium", "high") for e in events)


TRIALS = {
    "currents": (gen_currents, base_currents, cand_currents, "upload surges vs a fixed 50 MB/min line"),
    "nociceptor": (gen_pain, base_pain, cand_pain, "sustained storage errors vs latest-reading ranking"),
    "treaty": (gen_treaty, base_treaty, cand_treaty, "role breaches vs alert-on-every-keyboard"),
    "witness": (gen_fusion, base_fusion, cand_fusion, "coincident distinct witnesses vs three-signs-a-day"),
    "firmware": (gen_firmware, base_firmware, cand_firmware, "rollbacks/ambiguous vs any-change"),
    "dormouse": (gen_dormouse, base_dormouse, cand_dormouse, "plugs during sleep vs a plain timeline"),
}


def run_trial(name, seed=74, windows=WINDOWS, cases=CASES):
    gen, base, cand, what = TRIALS[name]
    rows, s = [], seed
    while len(rows) < windows:
        rng = random.Random(f"{name}:{s}")
        s += 1
        data = [gen(rng) for _ in range(cases)]
        truth = [c["label"] for c in data]
        b = balanced_accuracy([base(c) for c in data], truth)
        c = balanced_accuracy([cand(c) for c in data], truth)
        if b is None or c is None:
            continue                       # retest: this window lacked a class
        rows.append({"seed": s - 1, "baseline": round(b, 1), "candidate": round(c, 1), "gain": round(c - b, 1)})
    gains = [r["gain"] for r in rows]
    mean = sum(gains) / len(gains)
    ok = mean >= THRESHOLD and min(gains) >= FLOOR
    return {"organ": name, "what": what, "windows": rows, "mean_gain": round(mean, 1), "min_gain": round(min(gains), 1),
            "candidate_mean": round(sum(r["candidate"] for r in rows) / len(rows), 1),
            "baseline_mean": round(sum(r["baseline"] for r in rows) / len(rows), 1),
            "verdict": "accept" if ok else "reject"}


def run_all(seed=74):
    t = time.time()
    res = [run_trial(n, seed) for n in TRIALS]
    return {"ran": t, "seconds": round(time.time() - t, 2), "trials": res,
            "accepted": sum(r["verdict"] == "accept" for r in res), "total": len(res),
            "note": "synthetic cases only; a pass is not a real-world detection rate"}
