"""The ordered story (Project 74 016 Elephant Seal, 023 Bloodhound, 062 Cicada; Volume III A541-A560 time fossils).

  clock uncertainty   two events closer than their sources' combined uncertainty are "order ambiguous",
                      never given a false order
  unsampled spans     a source silent for more than 3x its interval leaves a marked gap
  earliest record     a subject's story starts at its earliest supported record; if its source was unsampled just
                      before, the report says earlier records may be missing instead of naming a first cause
"""

# seconds of clock uncertainty per source (engine clock is the same machine; event-log times are second-rounded)
SKEW = {"treaty": 3, "dormouse": 3, "currents": 60, "nociceptor": 1800, "firmware": 3600}
# fast organs run every 3 s but the body keeps one sample mark per 30 s, so 30 s is their recorded interval
INTERVAL = {"treaty": 30, "dormouse": 30, "currents": 60, "nociceptor": 1800, "firmware": 6 * 3600}


def gaps(samples, interval, now=None):
    """[(start, end)] where a source with this sampling interval was silent for more than 3 intervals."""
    s = sorted(samples)
    out = [(a, b) for a, b in zip(s, s[1:]) if b - a > 3 * interval]
    if now is not None and s and now - s[-1] > 3 * interval:
        out.append((s[-1], now))
    return out


def story(events, samples=None, now=None, limit=80):
    """events: organ events. samples: {organ: [t...]} times each organ actually ran. Returns ordered entries."""
    samples = samples or {}
    evs = sorted(events, key=lambda e: e.get("at", 0))
    out = []
    for i, e in enumerate(evs):
        skew = SKEW.get(e.get("organ"), 60)
        amb = False
        for j in (i - 1, i + 1):
            if 0 <= j < len(evs):
                o = evs[j]
                if o.get("organ") != e.get("organ") and abs(o["at"] - e["at"]) < skew + SKEW.get(o.get("organ"), 60):
                    amb = True
        out.append({"at": e["at"], "organ": e.get("organ"), "severity": e.get("severity"), "title": e.get("title"),
                    "subject": e.get("subject"), "order_ambiguous": amb})
    for organ, ts in samples.items():
        for a, b in gaps(ts, INTERVAL.get(organ, 60), now):
            out.append({"at": a, "until": b, "organ": organ, "severity": "info", "title": f"{organ} not sampled",
                        "subject": f"gap:{organ}", "unsampled": True})
    out.sort(key=lambda x: x["at"])
    return out[-limit:]


def origin(subject, events, samples=None):
    """Bloodhound: the earliest supported record for a subject, and whether earlier records may be missing."""
    rel = sorted((e for e in events if e.get("subject") == subject), key=lambda e: e["at"])
    if not rel:
        return {"subject": subject, "first": None, "complete": False, "note": "no records for this subject"}
    first = rel[0]
    organ = first.get("organ")
    ts = sorted((samples or {}).get(organ, []))
    before = [t for t in ts if t < first["at"]]
    interval = INTERVAL.get(organ, 60)
    complete = bool(before) and first["at"] - before[-1] <= 3 * interval
    note = "earliest supported record" if complete else "earlier records may be missing: the source wasn't sampled just before this"
    return {"subject": subject, "first": first.get("title"), "at": first["at"], "complete": complete, "note": note}
