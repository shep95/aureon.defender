"""Cyber weather (Project 74 216 Albatross, 018 Dragonfly freshness): one glance per hardware domain.

clear (fresh, nothing found) · breezy (low) · rain (medium) · storm (high) · fog (data missing or stale)
Missing monitoring data is fog, never clear skies.
"""
import time

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
SKY = {0: "clear", 1: "breezy", 2: "rain", 3: "storm"}
STALE = {"firmware": 2 * 86400, "ports": 120, "sleep": 120, "pain": 3 * 3600, "currents": 600}


def forecast(domains, now=None):
    """domains: {name: {"checked": t or None, "findings": [severity...]}} -> {name: {sky, why}}."""
    now = now or time.time()
    out = {}
    for name, d in domains.items():
        checked = d.get("checked")
        if not checked or now - checked > STALE.get(name, 3600):
            why = "no reading yet" if not checked else f"last reading {round((now - checked) / 60)} min ago"
            out[name] = {"sky": "fog", "why": why}
            continue
        worst = max((RANK.get(s, 0) for s in d.get("findings") or []), default=0)
        n = sum(1 for s in d.get("findings") or [] if RANK.get(s, 0) >= 1)
        out[name] = {"sky": SKY[worst], "why": "nothing found" if not n else f"{n} finding{'s' if n > 1 else ''}"}
    return out


def overall(fc):
    order = ["storm", "rain", "fog", "breezy", "clear"]
    skies = [v["sky"] for v in fc.values()]
    return next((s for s in order if s in skies), "fog")
