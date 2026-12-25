"""The hardware organism (0.7.0). Each test is a workflow test from the research books, named after its page.

Run:  cd windows && python -m unittest tests.test_organs -v
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

WIN = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(WIN), str(WIN.parent)]
TMP = Path(tempfile.mkdtemp(prefix="aureon-organs-"))
os.environ.setdefault("AUREON_DATA", str(TMP / "data"))
os.environ.setdefault("AUREON_USER", str(TMP / "user"))

from aureon_defender.organs import Body, chronos, hades, weather, witness  # noqa: E402
from aureon_defender.organs.currents import MB, Currents, parse_arp, parse_route_print  # noqa: E402
from aureon_defender.organs.dormouse import Dormouse  # noqa: E402
from aureon_defender.organs.firmware import Firmware, compare_versions, parse_boot_xml  # noqa: E402
from aureon_defender.organs.hades import MemStore  # noqa: E402
from aureon_defender.organs.nociceptor import Nociceptor, parse_events_xml  # noqa: E402
from aureon_defender.organs.treaty import Treaty, identity, parse_usb_id, roles_of  # noqa: E402

KBD = {"name": "USB Keyboard", "vid": "046D", "pid": "C31C", "serial": "5&2b1&0&2", "port": "hub1-port2", "roles": ["keyboard"]}
STICK = {"name": "SanDisk Ultra", "vid": "0781", "pid": "5581", "serial": "4C530001", "port": "hub1-port3", "roles": ["storage"]}


def sev(events):
    return [e["severity"] for e in events]


class Treaties(unittest.TestCase):
    def setUp(self):
        self.t = Treaty(store=MemStore(), reader=list)
        self.t.tick(now=100, devices=[KBD, STICK])          # learning run trusts what is plugged in

    def test_identity_strength(self):
        self.assertEqual(identity(STICK), ("0781:5581:4C530001", "strong"))
        self.assertEqual(identity(KBD), ("046D:C31C@hub1-port2", "weak"))
        self.assertEqual(parse_usb_id(r"USB\VID_0781&PID_5581\4C530001"), ("0781", "5581", "4C530001"))
        self.assertEqual(roles_of(["DiskDrive", "HIDClass", "Net"]), {"storage", "keyboard", "network"})

    def test_lamprey_role_change_is_high(self):
        """P74 173: switch a simulated accessory from one role to two and inspect the difference."""
        ev = self.t.tick(now=110, devices=[KBD, dict(STICK, roles=["storage", "keyboard"])])
        self.assertIn("high", sev(ev))
        self.assertIn("keyboard", ev[0]["title"])

    def test_abalone_one_role_approval(self):
        """P74 184: approve display output alone and confirm storage remains unapproved."""
        dock = {"name": "USB-C Dock", "vid": "17EF", "pid": "A396", "serial": "DK1", "port": "hub2-port1", "roles": ["audio", "storage"]}
        self.t.tick(now=120, devices=[KBD, STICK, dock])
        self.assertTrue(self.t.approve("17EF:A396:DK1", "audio", now=121))
        self.t.tick(now=122, devices=[KBD, STICK, dock])
        row = next(r for r in self.t.summary() if r["key"] == "17EF:A396:DK1")
        self.assertEqual(row["granted"], ["audio"])
        self.assertEqual(row["outside"], ["storage"])

    def test_sea_anemone_trial_expires(self):
        """P74 190: end a sample trial and check that no temporary grant remains."""
        new = {"name": "Card reader", "vid": "05E3", "pid": "0749", "serial": "CR9", "port": "hub2-port2", "roles": ["storage"]}
        self.t.tick(now=130, devices=[KBD, STICK, new])
        self.assertTrue(self.t.approve("05E3:0749:CR9", "storage", now=131, minutes=30))
        ev = self.t.tick(now=131 + 30 * 60 + 1, devices=[KBD, STICK, new])
        self.assertTrue(any("Trial ended" in e["title"] for e in ev))
        self.assertEqual(self.t.state["treaties"]["05E3:0749:CR9"]["grants"], {})

    def test_cannot_preapprove_absent_device(self):
        self.t.tick(now=140, devices=[KBD])
        self.assertFalse(self.t.approve("0781:5581:4C530001", "storage"))
        self.assertFalse(self.t.approve("NOPE:0000:X", "storage"))

    def test_barnacle_identical_twins_stay_ambiguous(self):
        """P74 177 / 189: connect two identical accessories and flag uncertain identity matches; a grant on one
        port can't authorize a second port."""
        twin = dict(KBD, port="hub2-port4")
        ev = self.t.tick(now=150, devices=[KBD, twin])
        self.assertEqual(sev(ev), ["low"])
        self.assertIn("moved to another port", ev[0]["title"])
        self.assertEqual(self.t.state["treaties"]["046D:C31C@hub2-port4"]["grants"], {})
        ev = self.t.tick(now=151, devices=[KBD, dict(KBD, port="hub3-port1", roles=["keyboard", "storage"])])
        self.assertIn("high", sev(ev))

    def test_charge_only_warning(self):
        """P74 166 / 168: compare a power-only cable with something that also advertises data."""
        cable = {"name": "USB-C Cable", "vid": "1A86", "pid": "7523", "serial": "", "port": "hub2-port1", "roles": []}
        self.assertEqual([e for e in self.t.tick(now=160, devices=[KBD, STICK, cable]) if e["severity"] == "high"], [])
        evil = dict(cable, port="hub2-port3", roles=["keyboard"])
        self.assertTrue(any("charger" in e["title"] for e in self.t.tick(now=161, devices=[KBD, STICK, evil])))

    def test_cloned_serial(self):
        clone = {"name": "Generic Flash", "vid": "090C", "pid": "1000", "serial": "4C530001", "port": "hub2-port2", "roles": ["storage"]}
        ev = self.t.tick(now=170, devices=[KBD, STICK, clone])
        self.assertTrue(any("share one serial" in e["title"] for e in ev))

    def test_revoke(self):
        self.assertTrue(self.t.revoke("0781:5581:4C530001"))
        self.assertEqual(self.t.state["treaties"]["0781:5581:4C530001"]["status"], "observed")


class FirmwareGenerations(unittest.TestCase):
    def reading(self, **kw):
        base = {"firmware_type": "UEFI", "system": {"vendor": "LENOVO", "version": "1.42.0", "date": "20251001"}, "secure_boot": True,
                "tpm": {"present": True, "enabled": True, "activated": True, "spec": "2.0", "version": "7.2.3"},
                "vbs": {"vbs": "running", "memory_integrity": True},
                "components": {"UEFI\\RES_{A}": {"name": "System Firmware", "version": "1.42.0"}}, "boots": []}
        base.update(kw)
        return base

    def test_versions(self):
        self.assertEqual(compare_versions("1.42", "1.43"), "up")
        self.assertEqual(compare_versions("1.42.0", "1.42"), "same")
        self.assertEqual(compare_versions("1.9", "1.43"), "up")
        self.assertEqual(compare_versions("2.0", "1.9.9"), "down")
        self.assertEqual(compare_versions("N2HET71W", "N2HET73W"), "ambiguous")

    def run_pair(self, after):
        seq = [self.reading(), after]
        f = Firmware(store=MemStore(), reader=lambda: seq.pop(0))
        f.check(now=1)
        return f, f.check(now=2)

    def test_rollback_is_high(self):
        """Vol III Cicada: rollback images require trusted provenance."""
        _, ev = self.run_pair(self.reading(system={"vendor": "LENOVO", "version": "1.38.0", "date": "20240101"}))
        self.assertEqual(sev(ev), ["high"])
        self.assertIn("rolled back", ev[0]["title"])

    def test_advance_is_a_note_and_approve_clears(self):
        f, ev = self.run_pair(self.reading(system={"vendor": "LENOVO", "version": "1.44.0", "date": "20261101"}))
        self.assertEqual(sev(ev), ["info"])
        f.approve()
        self.assertEqual(f.state["baseline"]["system"]["version"], "1.44.0")

    def test_ambiguous_and_unknown_component(self):
        """Vol III Nautilus: mark unknown components; ambiguous firmware versions are never guessed."""
        comps = {"UEFI\\RES_{A}": {"name": "System Firmware", "version": "F.21"}, "UEFI\\RES_{B}": {"name": "Intel ME", "version": "16.1"}}
        _, ev = self.run_pair(self.reading(components=comps))
        titles = " | ".join(e["title"] for e in ev)
        self.assertIn("not comparable", titles)
        self.assertIn("Unknown firmware component: Intel ME", titles)

    def test_secure_boot_off_and_tpm_gone(self):
        _, ev = self.run_pair(self.reading(secure_boot=False, tpm={"present": False}))
        self.assertEqual(sorted(sev(ev)), ["high", "high"])

    def test_missing_reading_is_not_a_change(self):
        _, ev = self.run_pair(self.reading(secure_boot=None, tpm=None, vbs=None))
        self.assertEqual(ev, [])

    def test_slow_boot_needs_history(self):
        xml = "".join(f"<Event><System><TimeCreated SystemTime='2026-12-{10 + i:02d}T08:00:00.000Z'/></System>"
                      f"<EventData><Data Name='MainPathBootTime'>{ms}</Data><Data Name='BootPostBootTime'>5000</Data></EventData></Event>"
                      for i, ms in enumerate([20000, 21000, 19000, 20500, 20000, 61000]))
        boots = parse_boot_xml(xml)
        self.assertEqual(len(boots), 6)
        f = Firmware(store=MemStore(), reader=lambda: self.reading(boots=boots))
        ev = f.check(now=5)
        self.assertTrue(any("start-up" in e["title"] for e in ev))
        self.assertFalse(any("start-up" in e["title"] for e in f.check(now=6)))      # told once

    def test_chambers(self):
        f = Firmware(store=MemStore(), reader=lambda: self.reading())
        f.check(now=1)
        names = [c["name"] for c in f.state["chambers"]]
        seq = [self.reading(), self.reading(components={"UEFI\\RES_{A}": {"name": "System Firmware", "version": "1.40.0"}})]
        g = Firmware(store=MemStore(), reader=lambda: seq.pop(0))
        g.check(now=1)
        g.check(now=2)
        self.assertEqual(g.state["chambers"][-1]["status"], "weak")
        self.assertEqual(names[:5], ["Firmware mode", "System firmware", "Secure Boot", "TPM", "Memory integrity"])


class Pain(unittest.TestCase):
    def test_sustained_storage_outranks_brief_spike(self):
        """P74 202: compare a brief CPU spike with sustained storage errors and inspect the ranking."""
        temps = iter([[("cpu", 50)]] * 11 + [[("cpu", 97)]])
        counts = iter([{("disk", 153): 3}] * 12)
        n = Nociceptor(store=MemStore(), events_reader=lambda: next(counts), temps_reader=lambda: next(temps), exhaustion_reader=list)
        for i in range(12):
            n.sample_temps(now=1000 + i * 60)
            n.sample_deep(now=1000 + i * 60)
        q = n.queue()
        self.assertEqual(q[0]["receptor"], "structural")
        self.assertEqual(q[1]["receptor"], "thermal")
        self.assertGreater(q[0]["urgency"], q[1]["urgency"] * 3)

    def test_fire_salamander_forecast(self):
        """P74 163: a fast rise is pain before it crosses the line."""
        temps = iter([[("cpu", c)] for c in (70, 74, 78, 82)])
        n = Nociceptor(store=MemStore(), events_reader=dict, temps_reader=lambda: next(temps), exhaustion_reader=list)
        for i in range(4):
            n.sample_temps(now=1000 + i * 60)
        sign = n.state["receptors"]["thermal"]["signs"]["thermal:cpu"]
        self.assertGreaterEqual(sign[0], 0.9)
        self.assertIn("forecast", sign[1])

    def test_no_reading_no_pain(self):
        n = Nociceptor(store=MemStore(), events_reader=dict, temps_reader=list, exhaustion_reader=list)
        n.sample_temps(now=1)
        n.sample_deep(now=1)
        self.assertEqual(n.queue(), [])

    def test_event_xml(self):
        xml = ("<Event><System><Provider Name='disk'/><EventID>7</EventID></System></Event>"
               "<Event><System><Provider Name='Microsoft-Windows-Kernel-Power' Guid='x'/><EventID Qualifiers='0'>41</EventID></System></Event>"
               "<Event><System><Provider Name='Other'/><EventID>7</EventID></System></Event>")
        self.assertEqual(parse_events_xml(xml), {("disk", 7): 1, ("Microsoft-Windows-Kernel-Power", 41): 1})


class SilentCurrents(unittest.TestCase):
    def feed(self, c, ups, downs=None, start=0, reset_at=None):
        sent = recv = 10 ** 6
        out = []
        for m, u in enumerate(ups):
            if m == reset_at:
                sent = recv = 10
            else:
                sent += int(u)
                recv += int((downs or [u * 2] * len(ups))[m])
            out += c.tick(now=start + 60 * m, counters={"Wi-Fi": (sent, recv)})
        return out

    def test_backup_twice_vs_sustained_outbound(self):
        c = Currents(store=MemStore(), counters=dict, gateway=lambda: None)
        ups = [1 * MB] * 40 + [200 * MB] * 5 + [1 * MB] * 5
        ev = self.feed(c, ups, downs=[2 * MB] * 40 + [1 * MB] * 5 + [2 * MB] * 5)
        surges = [e for e in ev if e["severity"] == "medium"]
        self.assertEqual(len(surges), 1)                 # one alert per surge, not one a minute

    def test_symmetric_transfer_and_spike_are_quiet(self):
        c = Currents(store=MemStore(), counters=dict, gateway=lambda: None)
        ups = [1 * MB] * 40 + [300 * MB] + [1 * MB] * 9
        self.assertEqual([e for e in self.feed(c, ups) if e["severity"] != "info"], [])

    def test_counter_reset_never_looks_like_a_surge(self):
        c = Currents(store=MemStore(), counters=dict, gateway=lambda: None)
        ev = self.feed(c, [1 * MB] * 50, reset_at=42)
        self.assertEqual(sev(ev), ["info"])

    def test_mosquito_slow_growth(self):
        """P74 128: add a small recurring sync and check whether the trend becomes visible."""
        c = Currents(store=MemStore(), counters=dict, gateway=lambda: None)
        days = {f"2026-12-{d:02d}": 100 * MB for d in range(1, 9)}
        days.update({"2026-12-09": 200 * MB, "2026-12-10": 210 * MB, "2026-12-11": 220 * MB, "2026-12-12": 1 * MB})
        c.state["days"]["Wi-Fi"] = days
        ev = c._mosquito(now=1)
        self.assertEqual(sev(ev), ["low"])
        self.assertEqual(c._mosquito(now=2), [])          # told once per day

    def test_stingray_router_change_and_flip(self):
        """P74 122: replace a lab router and verify that the change prompts review."""
        c = Currents(store=MemStore(), counters=dict, gateway=lambda: None)
        self.assertEqual(c.check_gateway(now=1, reading=("home via 192.168.1.1", "192.168.1.1", "AA:AA:AA:AA:AA:01")), [])
        self.assertEqual(sev(c.check_gateway(now=100, reading=("home via 192.168.1.1", "192.168.1.1", "BB:BB:BB:BB:BB:02"))), ["medium"])
        self.assertEqual(sev(c.check_gateway(now=200, reading=("home via 192.168.1.1", "192.168.1.1", "AA:AA:AA:AA:AA:01"))), ["high"])

    def test_parsers(self):
        route = "IPv4 Route Table\n  0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.20     35\n  0.0.0.0          0.0.0.0         10.0.0.1       10.0.0.5     25\n"
        self.assertEqual(parse_route_print(route), "10.0.0.1")
        self.assertEqual(parse_arp("  10.0.0.1            a4-2b-b0-11-22-33     dynamic", "10.0.0.1"), "A4:2B:B0:11:22:33")


class SleepAudit(unittest.TestCase):
    def test_plug_during_sleep_needs_fresh_approval(self):
        d = Dormouse(store=MemStore(), present=list)
        d.tick(now=0, ids=["USB\\VID_046D&PID_C077\\1"])
        ev, audit = d.tick(now=3600, ids=["USB\\VID_046D&PID_C077\\1", "HID\\VID_1234&PID_0001\\KEYBOARD"])
        self.assertEqual(sev(ev), ["high"])
        self.assertEqual(audit["fresh_approval"], ["HID\\VID_1234&PID_0001\\KEYBOARD"])

    def test_awake_plug_is_left_to_the_timeline(self):
        d = Dormouse(store=MemStore(), present=list)
        d.tick(now=0, ids=["A"])
        self.assertEqual(d.tick(now=3, ids=["A", "B"]), ([], None))

    def test_body_resets_treaty_after_sleep(self):
        kbd_id = "USB\\VID_046D&PID_C31C\\5&2b1&0&2"
        state = {"ids": [kbd_id], "devs": [KBD]}
        b = Body(root=tempfile.mkdtemp(dir=TMP), readers={"present": lambda: state["ids"], "treaty": lambda: state["devs"],
                                                          "describe": lambda i: {"name": "Keyboard", "category": "Keyboard"}})
        b.fast(now=1000)
        self.assertTrue(b.treaty.state["treaties"]["046D:C31C@hub1-port2"]["grants"])
        state["ids"] = []
        b.fast(now=1003)
        state["ids"] = [kbd_id]
        b.fast(now=5000)                                   # it came back while the PC slept
        self.assertEqual(b.treaty.state["treaties"]["046D:C31C@hub1-port2"]["grants"], {})


class Council(unittest.TestCase):
    def test_meerkat_third_witness_expired(self):
        """P74 003: let two checks pass and expire the third. The request must pause."""
        ws = [witness.Witness("user", "ok", at=100), witness.Witness("device", "ok", at=100), witness.Witness("policy", "ok", at=0, ttl=50)]
        d = witness.decide("export", "high", ws, now=120)
        self.assertFalse(d.proceed)
        self.assertEqual(d.expired, ["policy"])
        self.assertTrue(witness.decide("export", "medium", ws, now=120).proceed)

    def test_same_source_counts_once(self):
        ws = [witness.Witness("device", "ok", at=100), witness.Witness("device", "ok", at=101)]
        self.assertFalse(witness.decide("x", "medium", ws, now=102).proceed)

    def test_hammerhead_coincident_vs_spread(self):
        """P74 070: compare coincident alerts with the same signals spread over a day."""
        mk = lambda gap: [{"organ": o, "severity": "low", "at": 1000 + i * gap, "subject": "usb:X", "title": o}
                          for i, o in enumerate(["treaty", "dormouse", "currents"])]
        self.assertEqual(witness.fuse(mk(60))[0]["severity"], "medium")
        self.assertEqual(witness.fuse(mk(20000))[0]["severity"], "low")

    def test_wolf_reflex_contract(self):
        self.assertTrue(witness.reflex_allowed({"reversible": True, "ttl": 60, "journaled": True}))
        self.assertFalse(witness.reflex_allowed({"reversible": False, "ttl": 60, "journaled": True}))


class Story(unittest.TestCase):
    def test_elephant_seal_ambiguous_order(self):
        """P74 016: shift one clock and flag any order that remains ambiguous."""
        evs = [{"organ": "currents", "severity": "low", "at": 1000, "title": "a"}, {"organ": "treaty", "severity": "low", "at": 1030, "title": "b"},
               {"organ": "treaty", "severity": "low", "at": 5000, "title": "c"}]
        s = chronos.story(evs)
        self.assertEqual([x["order_ambiguous"] for x in s], [True, True, False])

    def test_cicada_unsampled_gap(self):
        """P74 062: jump between two snapshots and verify that unsampled intervals are marked."""
        s = chronos.story([], {"currents": [0, 60, 120, 3000, 3060]}, now=3100)
        self.assertEqual([x for x in chronos.story([], {"treaty": [0, 30, 60, 90]}, now=100) if x.get("unsampled")], [])
        self.assertEqual([(x["at"], x["until"]) for x in s if x.get("unsampled")], [(120, 3000)])

    def test_bloodhound_acknowledges_the_gap(self):
        """P74 023: remove the first record and verify that the report acknowledges the gap."""
        evs = [{"organ": "currents", "at": 3000, "subject": "nic:Wi-Fi", "title": "surge"}]
        self.assertTrue(chronos.origin("nic:Wi-Fi", evs, {"currents": [2940, 3000]})["complete"])
        self.assertFalse(chronos.origin("nic:Wi-Fi", evs, {"currents": [100, 3000]})["complete"])


class Weather(unittest.TestCase):
    def test_missing_data_is_fog(self):
        """P74 216: remove monitoring data and verify the forecast becomes fog instead of clear skies."""
        fc = weather.forecast({"ports": {"checked": 1000, "findings": []}, "currents": {"checked": None}}, now=1010)
        self.assertEqual(fc["ports"]["sky"], "clear")
        self.assertEqual(fc["currents"]["sky"], "fog")
        self.assertEqual(weather.overall(fc), "fog")
        fc = weather.forecast({"ports": {"checked": 1000, "findings": ["high"]}}, now=1010)
        self.assertEqual(weather.overall(fc), "storm")


class Lab(unittest.TestCase):
    def test_every_organ_passes_its_gain_gate(self):
        """Volume III method: 6 windows x 100 synthetic cases, mean gain >= 5 and no window below -3."""
        res = hades.run_all()
        for t in res["trials"]:
            self.assertEqual(len(t["windows"]), 6, t["organ"])
            self.assertEqual(t["verdict"], "accept", t)
            self.assertGreaterEqual(t["min_gain"], -3, t["organ"])
        self.assertEqual(res["accepted"], res["total"])

    def test_same_seed_same_result(self):
        """P74 025: replay a session with the same rules and compare the decisions."""
        self.assertEqual(hades.run_trial("treaty", seed=7), hades.run_trial("treaty", seed=7))


class Organism(unittest.TestCase):
    def test_body_summary_and_requests(self):
        b = Body(root=tempfile.mkdtemp(dir=TMP), readers={
            "present": lambda: [], "treaty": lambda: [STICK], "counters": lambda: {"Wi-Fi": (1, 1)}, "gateway": lambda: None,
            "pain_events": dict, "temps": list, "exhaustion": list,
            "firmware": lambda: {"firmware_type": "UEFI", "system": {"version": "1.0"}, "secure_boot": True, "tpm": None, "vbs": None, "components": {}}})
        b.fast(now=1000)
        b.minute(now=1000)
        b.deep(now=1000)
        b.check_firmware(now=1000)
        s = b.summary(now=1010)
        self.assertEqual(set(s["weather"]), {"firmware", "ports", "sleep", "pain", "currents"})
        self.assertEqual(s["overall"], "clear")
        self.assertTrue(b.request({"action": "revoke", "device": "0781:5581:4C530001"}))
        self.assertFalse(b.request({"action": "approve", "device": "nope", "role": "storage"}))
        self.assertFalse(b.request({"action": "format_disk"}))
        self.assertTrue(b.request({"action": "lab"}))
        self.assertEqual(b.summary(now=1011)["lab"]["accepted"], 6)


class EngineWiring(unittest.TestCase):
    def test_engine_runs_organs_and_takes_inbox_requests(self):
        import json
        from aureon_defender import core, engine
        d = Path(tempfile.mkdtemp(dir=TMP))
        st = core.Settings(d / "s.json")
        st.save({"watch_folders": [str(d / "w")], "use_defender_engine": False})
        (d / "w").mkdir()
        e = engine.Engine(settings=st, journal=core.Journal(d / "ev.jsonl"))
        devs = {"now": [STICK]}
        e._organ_readers = {"present": lambda: [], "treaty": lambda: devs["now"], "counters": dict, "gateway": lambda: None,
                            "pain_events": dict, "temps": list, "exhaustion": list,
                            "firmware": lambda: {"firmware_type": "UEFI", "system": {"version": "2.0"}, "secure_boot": True,
                                                 "tpm": None, "vbs": None, "components": {}}}
        self.assertIn("organs_fast", [t[0] for t in e.tasks])
        e.t_organs_fast()
        e.t_firmware()
        self.assertEqual(e.state["organs"]["chambers"][0]["value"], "UEFI")
        devs["now"] = [STICK, dict(KBD, name="Fast Charger 65W", port="hub2-port1")]
        e.t_organs_fast()
        titles = [x["title"] for x in e.j.recent(20)]
        self.assertTrue(any("looks like a charger" in t for t in titles), titles)
        e.t_organs()
        self.assertIn("charger", " ".join(r["name"] or "" for r in e.state["organs"]["treaties"]).lower())
        box = core.data_dir() / "inbox"
        box.mkdir(exist_ok=True)
        (box / "1.json").write_text(json.dumps({"type": "organs", "action": "revoke", "device": "0781:5581:4C530001"}), encoding="utf-8")
        e.t_inbox()
        self.assertEqual(e.body.treaty.state["treaties"]["0781:5581:4C530001"]["status"], "observed")
        self.assertIn("revoke done", e.j.recent(5)[0]["title"] + " " + " ".join(x["title"] for x in e.j.recent(5)))

    def test_agent_route_validates(self):
        from unittest import mock
        from aureon_defender import agent
        api = agent.Api.__new__(agent.Api)
        api.readonly, api.studio = False, None
        with mock.patch.object(agent, "engine_alive", return_value=(True, {})), mock.patch.object(agent, "inbox") as ib:
            self.assertEqual(api.post("/api/organs", {"action": "format"})[0], 400)
            self.assertEqual(api.post("/api/organs", {"action": "approve", "role": "root"})[0], 400)
            self.assertEqual(api.post("/api/organs", {"action": "approve", "role": "storage", "minutes": 99999})[0], 400)
            self.assertEqual(api.post("/api/organs", {"action": "approve", "device": "A:B:C", "role": "storage", "minutes": 30})[0], 200)
            self.assertEqual(ib.call_args[0][0]["type"], "organs")


if __name__ == "__main__":
    unittest.main()
