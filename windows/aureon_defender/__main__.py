"""aureon.defender command line.

  aureon.defender                  open the dashboard (starts a portable session if not installed)
  aureon.defender install          install for all users (asks for admin)  | uninstall [--purge]
  aureon.defender run              portable: engine + dashboard + widget in this session, no install
  aureon.defender engine           24/7 engine (what the SYSTEM task runs)
  aureon.defender agent [--open] [--no-widget]
  aureon.defender scan PATH        scan a file or folder now and print verdicts
  aureon.defender status           one-screen status
  aureon.defender update           refresh threat feeds now
  aureon.defender studio list | preset [Nocturne] | restore
  aureon.defender quarantine list | restore ID | delete ID
  aureon.defender settings --apply FILE     (used by the dashboard through the admin prompt)
"""
import argparse
import os
import json
import sys
import threading
import time
from pathlib import Path


def _status():
    from .agent import engine_alive
    alive, st = engine_alive()
    if not st:
        print("Engine has never run on this PC.")
        return 1
    c = st.get("counts", {})
    print(f"Aureon Defender {st.get('version')}  engine {'RUNNING' if alive else 'STOPPED'}  ({'online' if st.get('online') else 'offline mode'})")
    print(f"  scanned {c.get('scanned', 0)}  quarantined {c.get('quarantined', 0)}  alerts {c.get('alerts', 0)}  known-bad hashes {st.get('reputation', 0)}")
    for m, s in sorted(st.get("modules", {}).items()):
        print(f"  {m:<12} {s}")
    return 0 if alive else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aureon.defender")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("install")
    u = sub.add_parser("uninstall"); u.add_argument("--purge", action="store_true")
    sub.add_parser("run")
    sub.add_parser("engine")
    a = sub.add_parser("agent"); a.add_argument("--open", action="store_true"); a.add_argument("--no-widget", action="store_true")
    op = sub.add_parser("open"); op.add_argument("--url")
    s = sub.add_parser("scan"); s.add_argument("path"); s.add_argument("--json", action="store_true")
    sub.add_parser("status")
    sub.add_parser("update")
    st = sub.add_parser("studio"); st.add_argument("action", choices=["list", "preset", "restore"]); st.add_argument("name", nargs="?")
    q = sub.add_parser("quarantine"); q.add_argument("action", choices=["list", "restore", "delete"]); q.add_argument("id", nargs="?")
    se = sub.add_parser("settings"); se.add_argument("--apply"); se.add_argument("--sha256")
    lk = sub.add_parser("leaks"); lk.add_argument("action", choices=["list", "fix"]); lk.add_argument("id", nargs="?")
    dv = sub.add_parser("devices"); dv.add_argument("action", choices=["list", "sweep", "clear"])
    sub.add_parser("native-host")
    ct = sub.add_parser("controls"); ct.add_argument("action", choices=["telemetry-close", "telemetry-open", "usb-block", "usb-allow", "wifi-on", "wifi-off"])
    hd = sub.add_parser("harden"); hd.add_argument("--apply", action="store_true"); hd.add_argument("--undo", action="store_true")
    hw = sub.add_parser("hardware"); hw.add_argument("--report", action="store_true")
    og = sub.add_parser("organs", help="the hardware organism: weather, pain, boot chambers, port treaties, currents, the lab")
    og.add_argument("--lab", action="store_true", help="run the synthetic paired trials now"); og.add_argument("--json", action="store_true")
    me = sub.add_parser("memory", help="silent memory: status, fold now, versions, put a file back, duplicates")
    me.add_argument("action", choices=["status", "now", "versions", "restore", "dupes"]); me.add_argument("path", nargs="?")
    me.add_argument("--version", type=int, default=1, help="1 = newest held, 2 = the one before, ..."); me.add_argument("--out")
    args = ap.parse_args(argv)
    cmd = args.cmd or "open"

    if cmd == "install":
        from .install import install
        return install()
    if cmd == "uninstall":
        from .install import uninstall
        return uninstall(args.purge)
    if cmd == "engine":
        import traceback
        from .core import log
        log(f"engine starting (user {os.environ.get('USERNAME')})")
        try:
            from .engine import Engine
            eng = Engine()
            log("engine initialised")
            eng.run()
        except Exception:
            log("engine crashed:\n" + traceback.format_exc())
            raise
        return 0
    if cmd == "agent":
        from .agent import run_agent
        run_agent(with_widget=not args.no_widget, open_ui=args.open)
        return 0
    if cmd == "open" and getattr(args, "url", None):
        pass
    if cmd in ("run", "open"):
        from .agent import engine_alive, open_dashboard, run_agent
        from .core import user_dir
        info_p = user_dir() / "agent.json"
        if cmd == "open" and info_p.exists():
            try:
                import urllib.request
                info = json.loads(info_p.read_text())
                urllib.request.urlopen(f"http://127.0.0.1:{info['port']}/api/state", timeout=1)
            except Exception as e:
                if getattr(e, "code", None) == 403:      # agent is alive (it rejected the token-less call)
                    open_dashboard()
                    return 0
        engine_thread = None
        if not engine_alive()[0]:
            from .engine import Engine
            eng = Engine()
            engine_thread = threading.Thread(target=eng.run, name="aureon-engine", daemon=True)
            engine_thread.start()
        run_agent(with_widget=True, open_ui=True, portable=True, engine_thread=engine_thread)
        return 0
    if cmd == "scan":
        from .engine import Engine
        from .scanner import Scanner
        from .core import Settings
        sc = Scanner(Settings().load())
        p = Path(args.path).expanduser()
        files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file()]
        bad = 0
        for f in files:
            r = sc.scan(f)
            if r["verdict"] not in ("clean", "skipped"):
                bad += 1
            if args.json:
                print(json.dumps(r))
            elif r["verdict"] not in ("clean", "skipped"):
                print(f"{r['verdict'].upper():<10} {f}\n           {'; '.join(r['reasons'])}")
        if not args.json:
            print(f"{len(files)} files scanned, {bad} findings")
        return 3 if bad else 0
    if cmd == "memory":
        from .core import Settings
        from .memory import Keeper, fm
        k = Keeper(settings=Settings().load())
        if args.action == "status":
            print(json.dumps(k.status(), indent=1)); return 0
        if args.action == "now":
            print(json.dumps(k.run_once(), indent=1)); return 0
        if args.action == "dupes":
            print(json.dumps(k.dupes(), indent=1)); return 0
        if not args.path:
            print("give the path of the file"); return 2
        with fm.FoldMemory(k.store) as m:
            if args.action == "versions":
                print(json.dumps(m.versions(args.path), indent=1)); return 0
            res = m.unfold(args.path, dest=args.out or args.path + ".restored", version=args.version)
            print(json.dumps(res, indent=1)); return 0 if res.get("ok") else 1
    if cmd == "status":
        return _status()
    if cmd == "update":
        from .feeds import Feeds, online
        from .scanner import Reputation
        if not online():
            print("Offline: keeping the cached feeds.")
            return 1
        print(Feeds().update(Reputation()))
        return 0
    if cmd == "studio":
        from .studio import DEFAULT_PRESET, PRESETS, Studio
        if args.action == "preset" and (args.name or DEFAULT_PRESET) not in PRESETS:
            print(f"unknown look {args.name!r}: aureon has one look, {DEFAULT_PRESET}")
            return 2
        s = Studio()
        if args.action == "list":
            for n, p in PRESETS.items():
                print(f"{n:<10} {p['mode']:<6} accent {p['accent']}  widget font {p['widget']['font']}")
        elif args.action == "preset":
            print(json.dumps(s.apply_preset(args.name or DEFAULT_PRESET), indent=1))
        else:
            print(f"restored {s.restore()} settings")
        return 0
    if cmd == "quarantine":
        from .quarantine import Vault
        v = Vault()
        if args.action == "list":
            for m in v.list():
                print(f"{m['id']}  {time.strftime('%Y-%m-%d %H:%M', time.localtime(m['t']))}  {m['original']}")
        elif args.action == "restore":
            print("restored to", v.restore(args.id))
        else:
            v.delete(args.id)
        return 0
    if cmd == "harden":
        from .harden import apply_machine, plan, score, undo_machine
        from .core import log
        if args.apply:
            changed = apply_machine()
            log(f"protect-this-PC applied: {changed}")
            print("changed:", ", ".join(changed) or "nothing")
            return 0
        if args.undo:
            print(f"restored {undo_machine()} settings")
            return 0
        items = plan()
        for i in items:
            print(f"{'ok  ' if i['done'] else 'TODO'} {i['group']:<9} {i['title']}")
        print(f"{score(items)}% protected")
        return 0
    if cmd == "hardware":
        from .hardware import write_report
        from .devices import timeline, history, live_log
        out, data = write_report(timeline(history(fallback=False), live_log()))
        print(out)
        if args.report:
            os.startfile(str(out))
        return 0
    if cmd == "organs":
        if args.lab:
            from .organs.hades import run_all
            res = run_all()
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                for t in res["trials"]:
                    print(f"{t['organ']:<11} {t['verdict']:<7} baseline {t['baseline_mean']:>5}  candidate {t['candidate_mean']:>5}  "
                          f"gain {t['mean_gain']:>5} (worst window {t['min_gain']})  {t['what']}")
                print(f"{res['accepted']}/{res['total']} accepted. {res['note']}.")
            return 0 if res["accepted"] == res["total"] else 1
        from .core import data_dir, load_json
        o = (load_json(data_dir() / "status.json", {}) or {}).get("organs")
        if not o:
            print("the protection engine hasn't reported the hardware organism yet (it starts with the engine).")
            return 1
        if args.json:
            print(json.dumps(o, indent=2, default=str))
            return 0
        print("weather: " + o.get("overall", "?") + "  " + "  ".join(f"{k}={v['sky']}" for k, v in o.get("weather", {}).items()))
        for p in o.get("pain", [])[:5]:
            print(f"pain     {p['severity']:<6} {p['what']}  -> {p['advice']}")
        for c in o.get("chambers", []):
            print(f"chamber  {c['status']:<7} {c['name']}: {c['value']}")
        for t in o.get("treaties", [])[:15]:
            print(f"treaty   {t['status']:<8} {t.get('name') or t['key']}  roles {','.join(t['roles']) or 'power'}"
                  + (f"  not approved: {','.join(t['outside'])}" if t.get("outside") else ""))
        return 0
    if cmd == "controls":
        from . import controls as c
        from .core import log
        a = args.action
        res = {"telemetry-close": c.close_telemetry, "telemetry-open": c.reopen_telemetry,
               "usb-block": lambda: c.set_usb_storage(True), "usb-allow": lambda: c.set_usb_storage(False),
               "wifi-on": lambda: c.set_wifi_allowlist(True), "wifi-off": lambda: c.set_wifi_allowlist(False)}[a]()
        log(f"controls {a}: {res}")
        print(res)
        return 0
    if cmd == "native-host":
        from .noah import native_host_loop
        native_host_loop()
        return 0
    if cmd == "leaks":
        from .leaks import audit, fix, fix_machine, MACHINE_SAFE
        if args.action == "list":
            for r in audit():
                print(f"{'ok  ' if r['ok'] else 'LEAK'} {r['title']:<42} {'' if r['ok'] else r['fix']}")
            return 0
        (fix_machine if args.id in MACHINE_SAFE else fix)(args.id)
        print(f"fixed {args.id}")
        return 0
    if cmd == "devices":
        from .core import data_dir
        from .devices import sweep
        if args.action == "clear":
            for f in ("devices.jsonl", "devices.json"):
                (data_dir() / f).unlink(missing_ok=True)
            print("Aureon's device log cleared (Windows' own records were not touched)")
            return 0
        snap = sweep()
        if args.action == "list":
            for e in snap["timeline"][:60]:
                print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(e['t']))}  {e['kind']:<16} {e['category']:<22} {e['name']}"
                      + ("   <- tracking tag" if e.get("tracker") else ""))
        print(f"{len(snap['devices'])} devices known, {len(snap['present'])} connected now")
        return 0
    if cmd == "settings" and args.apply:
        import hashlib
        import hmac
        from .agent import inbox
        from .core import Settings, log
        raw = Path(args.apply).read_bytes()
        Path(args.apply).unlink(missing_ok=True)
        # the request file sits in the user's folder: apply it only if it is exactly what the dashboard asked for
        if not args.sha256 or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), args.sha256):
            log("settings --apply refused: the request file changed after the admin prompt")
            return 2
        Settings().save(json.loads(raw.decode("utf-8")))
        inbox({"type": "reload"})            # the engine picks the change up now, not at its next restart
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
