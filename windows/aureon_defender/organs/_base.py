"""Shared pieces for the organs: their state folder, event shape and small robust statistics."""
import json
import math
import time
from pathlib import Path

from ..core import atomic_write, data_dir, load_json

NOWIN = 0x08000000          # CREATE_NO_WINDOW for the few Windows tools an organ runs


def folder(root=None) -> Path:
    p = Path(root) if root else data_dir() / "organs"
    p.mkdir(parents=True, exist_ok=True)
    return p


class Store:
    """One JSON file per organ. Reads never fail (a damaged file starts the organ learning again)."""
    def __init__(self, name, root=None):
        self.path = folder(root) / f"{name}.json"

    def load(self, default=None):
        return load_json(self.path, default if default is not None else {})

    def save(self, data):
        atomic_write(self.path, json.dumps(data, default=str))


def event(organ, severity, title, detail="", subject="", now=None, **extra):
    """The engine journals these as they are (kind "organ"), so the activity timeline shows them."""
    return {"severity": severity, "kind": "organ", "organ": organ, "title": title, "detail": detail,
            "subject": subject or organ, "at": now if now is not None else time.time(), **extra}


def median(xs):
    s = sorted(xs)
    n = len(s)
    if not n:
        return 0.0
    return float(s[n // 2]) if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def mad(xs):
    """Median absolute deviation: a spread that one huge value can't drag around (unlike the standard deviation)."""
    m = median(xs)
    return median([abs(x - m) for x in xs])


def slope(points):
    """Least-squares slope of [(t, y)] in y per unit of t; 0 when there is nothing to fit."""
    n = len(points)
    if n < 2:
        return 0.0
    mt = sum(t for t, _ in points) / n
    my = sum(y for _, y in points) / n
    den = sum((t - mt) ** 2 for t, _ in points)
    return 0.0 if den == 0 else sum((t - mt) * (y - my) for t, y in points) / den


def version_tuple(v):
    """'1.23.4' -> (1, 23, 4). Anything with letters or other separators is not comparable: None."""
    if v is None:
        return None
    s = str(v).strip().lstrip("vV")
    if not s:
        return None
    parts = s.replace("_", ".").split(".")
    if not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def log10p(n):
    return math.log10(max(1, n))
