"""Silent currents on every network adapter (Volume III A341-A360 Vampire Squid; Project 74 Mosquito 128,
Hummingbird 125, Stingray 122).

  counter reset   a byte counter went backwards (driver restart, sleep): no negative delta, so it can't look like a surge
  upload surge    outbound per minute above max(median + 6 MAD, 5 x median, 20 MB) of the last 2 hours AND more than
                  3x inbound, for 3 minutes in a row; one alert per surge (no duplicate alerts)
  Mosquito        the daily outbound total was above 125% of the 7-day median on each of the last 3 days and >= 50 MB
  Hummingbird     the busiest minute beside the average, so short spikes the average hides stay visible
  Stingray        each network's gateway hardware address: changed once = medium (router replaced, or something
                  answering in its place); flipping back and forth = high (the shape of ARP spoofing)
"""
import os
import re
import subprocess
import time

from ._base import NOWIN, Store, event, mad, median

ORGAN = "currents"
MB = 1024 * 1024
WINDOW_MIN = 120
SURGE_FLOOR = 20 * MB
SURGE_RUN = 3
DAYS_KEEP = 10
FLIP_WINDOW = 3600
IGNORE_NIC = re.compile(r"loopback|isatap|teredo|vethernet|virtualbox|vmware|bluetooth|pseudo", re.I)


def read_counters():
    """{nic: (bytes_sent, bytes_recv)}."""
    try:
        import psutil
        return {n: (c.bytes_sent, c.bytes_recv) for n, c in psutil.net_io_counters(pernic=True).items() if not IGNORE_NIC.search(n)}
    except Exception:
        return {}


def parse_route_print(text):
    """Default gateway IPv4 from `route print -4 0.0.0.0` output (lowest metric)."""
    best = None
    for line in (text or "").splitlines():
        m = re.match(r"\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)", line)
        if m and (best is None or int(m.group(3)) < best[1]):
            best = (m.group(1), int(m.group(3)))
    return best[0] if best else None


def parse_arp(text, ip):
    for line in (text or "").splitlines():
        m = re.match(rf"\s*{re.escape(ip)}\s+([0-9a-fA-F]{{2}}(?:[-:][0-9a-fA-F]{{2}}){{5}})", line)
        if m:
            return m.group(1).replace("-", ":").upper()
    return None


def read_gateway():
    """(network label, gateway ip, gateway mac) or None. The label is the Wi-Fi name when there is one."""
    if os.name != "nt":
        return None
    def run(args):
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=15, creationflags=NOWIN, encoding="utf-8", errors="ignore").stdout
        except Exception:
            return ""
    ip = parse_route_print(run(["route", "print", "-4", "0.0.0.0"]))
    if not ip:
        return None
    mac = parse_arp(run(["arp", "-a", ip]), ip)
    ssid = re.search(r"^\s*SSID\s*:\s*(.+)$", run(["netsh", "wlan", "show", "interfaces"]), re.M)
    return ((ssid.group(1).strip() if ssid else "wired") + " via " + ip, ip, mac)


class Currents:
    def __init__(self, store=None, counters=None, gateway=None):
        self.store = store or Store(ORGAN)
        self.counters = counters or read_counters
        self.gateway = gateway or read_gateway
        self.state = self.store.load({})
        for k, v in (("last", {}), ("minutes", {}), ("days", {}), ("surge", {}), ("gateways", {}), ("resets", 0)):
            self.state.setdefault(k, v)

    def tick(self, now=None, counters=None):
        """Call about once a minute."""
        now = now or time.time()
        cur = self.counters() if counters is None else counters
        events = []
        last = self.state["last"]
        for nic, (sent, recv) in cur.items():
            prev = last.get(nic)
            last[nic] = [now, sent, recv]
            if not prev:
                continue
            dt = max(1.0, now - prev[0])
            if sent < prev[1] or recv < prev[2]:
                self.state["resets"] += 1
                events.append(event(ORGAN, "info", f"{nic}: byte counters restarted", "Adapter reset, driver reload or sleep. That minute is skipped, so it can't look like a surge.", f"nic:{nic}", now))
                continue
            if dt > 600:                                      # slept or engine paused: no rate from a long gap
                continue
            up, down = (sent - prev[1]) * 60 / dt, (recv - prev[2]) * 60 / dt
            mins = self.state["minutes"].setdefault(nic, [])
            mins.append([now, up, down])
            del mins[:-WINDOW_MIN - SURGE_RUN]
            day = time.strftime("%Y-%m-%d", time.localtime(now))
            d = self.state["days"].setdefault(nic, {})
            d[day] = d.get(day, 0) + up * dt / 60
            for k in sorted(d)[:-DAYS_KEEP]:
                d.pop(k)
            events += self._surge(nic, mins, now)
        events += self._mosquito(now)
        self.state["checked"] = now
        self.store.save(self.state)
        return events

    def _surge(self, nic, mins, now):
        if len(mins) < 30 + SURGE_RUN:
            return []
        hist = [m[1] for m in mins[:-SURGE_RUN]]
        med = median(hist)
        line = max(med + 6 * mad(hist), 5 * med, SURGE_FLOOR)
        recent = mins[-SURGE_RUN:]
        surging = all(m[1] > line and m[1] > 3 * max(m[2], 1) for m in recent)
        s = self.state["surge"].get(nic)
        if surging and not s:
            total = sum(m[1] for m in recent)
            self.state["surge"][nic] = {"since": recent[0][0]}
            return [event(ORGAN, "medium", f"Unusual upload on {nic}",
                          f"{total / MB:.0f} MB sent in {SURGE_RUN} minutes, mostly outbound (usual: {med / MB:.1f} MB/min). Backups and uploads you started do this; if you didn't, check Network & power for the program.",
                          f"nic:{nic}", now)]
        if not surging and s and mins[-1][1] < line:
            self.state["surge"].pop(nic, None)
        return []

    def _mosquito(self, now):
        out = []
        told = self.state.setdefault("mosquito_told", {})
        for nic, d in self.state["days"].items():
            days = sorted(d)
            if len(days) < 8:
                continue
            last3, before = days[-4:-1], days[-11:-4]       # finished days only
            if len(before) < 4:
                continue
            base = median([d[k] for k in before])
            if all(d[k] > 1.25 * base and d[k] >= 50 * MB for k in last3) and told.get(nic) != last3[-1]:
                told[nic] = last3[-1]
                out.append(event(ORGAN, "low", f"Upload on {nic} has been growing for 3 days",
                                 f"{d[last3[-1]] / MB:.0f} MB yesterday against a usual {base / MB:.0f} MB a day. A sync or backup that grew, or something sending a little more every day.",
                                 f"nic:{nic}", now))
        return out

    def check_gateway(self, now=None, reading=None):
        """Stingray. Call every few minutes."""
        now = now or time.time()
        g = self.gateway() if reading is None else reading
        if not g or not g[2]:
            return []
        label, ip, mac = g
        rec = self.state["gateways"].setdefault(label, {"mac": mac, "first": now, "changes": []})
        if rec["mac"] == mac:
            rec["seen"] = now
            self.store.save(self.state)
            return []
        rec["changes"].append([now, rec["mac"], mac])
        rec["changes"] = [c for c in rec["changes"] if now - c[0] <= FLIP_WINDOW * 24]
        flips = [c for c in rec["changes"] if now - c[0] <= FLIP_WINDOW]
        back = any(c[1] == mac for c in flips[:-1]) or len(flips) >= 3
        old = rec["mac"]
        rec["mac"], rec["seen"] = mac, now
        self.store.save(self.state)
        if back:
            return [event(ORGAN, "high", f"Your router's hardware address keeps switching on {label}",
                          f"{old} <-> {mac} within the hour. Two machines answering as the router is how ARP spoofing intercepts traffic. Disconnect, and check for an unknown device on the network.",
                          f"gw:{label}", now)]
        return [event(ORGAN, "medium", f"The router on {label} answers from a different hardware address",
                      f"{old} -> {mac}. Normal if the router was replaced or reset; otherwise something may be answering in its place.",
                      f"gw:{label}", now)]

    def summary(self):
        out = []
        for nic, mins in self.state["minutes"].items():
            if not mins:
                continue
            ups = [m[1] for m in mins]
            peak = max(mins, key=lambda m: m[1])
            out.append({"nic": nic, "avg_up_mb_min": round(sum(ups) / len(ups) / MB, 2), "peak_up_mb_min": round(peak[1] / MB, 2),
                        "peak_at": peak[0], "surging": nic in self.state["surge"],
                        "today_up_mb": round(self.state["days"].get(nic, {}).get(time.strftime("%Y-%m-%d"), 0) / MB, 1)})
        return {"adapters": out, "resets": self.state["resets"],
                "gateways": [{"network": k, "mac": v["mac"], "changes": len(v.get("changes", []))} for k, v in self.state["gateways"].items()]}
