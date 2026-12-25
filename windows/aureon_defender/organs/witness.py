"""Witness council: how many independent, fresh signs a hardware decision needs, and how weak signs combine.

Meerkat (Project 74, 003)       a sensitive action needs independent witnesses; an expired one counts as none.
Black Widow (205)               "mathematical gravity": the more sensitive the resource, the more witnesses.
Hammerhead (070)                weak signs that coincide become one incident (noisy-OR over distinct sources);
                                the same signs spread over a day stay weak.
Wolf (212)                      a reflex may act before analysis only if it is reversible, time-limited and journaled.
"""
from dataclasses import dataclass, field

REQUIRED = {"low": 1, "medium": 2, "high": 3}          # gravity: witnesses needed by sensitivity
FUSE_WINDOW = 600                                       # seconds within which signs count as coincident
SEV_P = {"info": 0.05, "low": 0.2, "medium": 0.45, "high": 0.8}
P_SEV = [(0.8, "high"), (0.45, "medium"), (0.2, "low"), (0.0, "info")]


@dataclass
class Witness:
    source: str
    claim: str
    at: float
    ttl: float = 300.0
    strength: float = 1.0

    def fresh(self, now):
        return now - self.at <= self.ttl


@dataclass
class Decision:
    action: str
    proceed: bool
    needed: int
    have: list = field(default_factory=list)
    expired: list = field(default_factory=list)
    reason: str = ""


def decide(action, sensitivity, witnesses, now):
    """Proceed only with REQUIRED[sensitivity] distinct sources whose witness is still fresh."""
    needed = REQUIRED.get(sensitivity, 3)
    fresh, stale = {}, []
    for w in witnesses:
        if w.fresh(now):
            fresh.setdefault(w.source, w)
        else:
            stale.append(w.source)
    have = sorted(fresh)
    ok = len(have) >= needed
    if ok:
        reason = f"{len(have)} independent witnesses ({', '.join(have)})"
    else:
        missing = needed - len(have)
        reason = f"paused: needs {missing} more independent witness{'es' if missing > 1 else ''}"
        if stale:
            reason += f"; expired: {', '.join(sorted(set(stale) - set(have)))}"
    return Decision(action, ok, needed, have, sorted(set(stale) - set(have)), reason)


def fuse(events, window=FUSE_WINDOW):
    """Group events by subject; inside each group, signs from distinct sources within `window` seconds are fused:
    p = 1 - prod(1 - p_i). Returns incidents sorted by probability, highest first."""
    by = {}
    for e in events:
        by.setdefault(e.get("subject") or e.get("organ"), []).append(e)
    out = []
    for subject, evs in by.items():
        evs = sorted(evs, key=lambda e: e.get("at", 0))
        start = 0
        best = None
        for i in range(len(evs)):
            while evs[i]["at"] - evs[start]["at"] > window:
                start += 1
            group = evs[start:i + 1]
            per_source = {}
            for e in group:
                src = e.get("organ") or e.get("source") or "?"
                per_source[src] = max(per_source.get(src, 0.0), SEV_P.get(e.get("severity"), 0.05))
            q = 1.0
            for p in per_source.values():
                q *= 1 - p
            p = 1 - q
            if best is None or p > best[0]:
                best = (p, sorted(per_source), group)
        if best:
            p, sources, group = best
            sev = next(s for th, s in P_SEV if p >= th - 1e-9)
            out.append({"subject": subject, "p": round(p, 3), "severity": sev, "sources": sources,
                        "signs": len(group), "first": group[0]["at"], "last": group[-1]["at"],
                        "titles": [e.get("title", "") for e in group][:6]})
    return sorted(out, key=lambda x: -x["p"])


def reflex_allowed(reflex):
    """Wolf instinct contract: act locally before analysis only when the action can be undone, ends by itself and
    leaves a record. Anything else waits for the owner."""
    return bool(reflex.get("reversible") and reflex.get("ttl", 0) > 0 and reflex.get("journaled"))
