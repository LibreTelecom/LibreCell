"""librecell <component> ...

  demo   simulated network: core + 2 cells (CA, handover) + 3 UEs + Wi-Fi interferer + WebUI
  core   core network + softswitch (voice/SMS, SIP trunks, SS7) + WebUI (cells connect over N2/N3)
  op     operator / WISP: create a network, issue and revoke subscriber credentials
  sim    device SoftSIM wallet: device key, credentials, known networks
  sdr    over-the-air PHY test with an SDR (or IQ files): tx / rx / loopback
"""
import argparse
import os
import sys
import time


def _webui(core, sim, host, port, token):
    from .webui.server import App, serve
    app = App(core, sim, token)
    serve(app, host, port)
    print(f"WebUI: http://{host}:{port}/?token={app.token}", flush=True)
    return app


def demo(argv):
    ap = argparse.ArgumentParser(prog="librecell demo")
    ap.add_argument("--state", default="state", help="directory for operator, SoftSIMs and core.db")
    ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--token"); ap.add_argument("--no-handover", action="store_true")
    ap.add_argument("--no-ca", action="store_true")
    ap.add_argument("--slots", type=int, help="run N slots then exit (headless)")
    ap.add_argument("--sip", default="127.0.0.1:5070", help="softswitch SIP bind for trunks (host:port)")
    ap.add_argument("--public-ip", help="address announced in SIP/SDP to trunks (NAT)")
    a = ap.parse_args(argv)
    os.makedirs(a.state, exist_ok=True)
    from .sim import demo as build
    h, _, p = a.sip.rpartition(":")
    sim = build(a.state, handover=not a.no_handover, ca=not a.no_ca, sip_bind=(h, int(p)), public_ip=a.public_ip)
    if a.slots:
        sim.run(a.slots)
        s = sim.status()
        for u in s["ues"]:
            print(u["name"], u["state"], u["ip"], u["app"])
        sim.close()
        return 0
    _webui(sim.core, sim, a.host, a.port, a.token)
    sim.start_thread()
    try:
        while True:
            time.sleep(5)
            print(f"slot {sim.slot}  {sim.slot_time_ms:.0f} ms/slot  UEs: " +
                  ", ".join(f"{u.name}={u.state}" for u in sim.ues), flush=True)
    except KeyboardInterrupt:
        sim.close()
    return 0


def core(argv):
    ap = argparse.ArgumentParser(prog="librecell core")
    ap.add_argument("--operator", default="operator.json")
    ap.add_argument("--n2", default="127.0.0.1:38412"); ap.add_argument("--n3", default="127.0.0.1:2152")
    ap.add_argument("--db", default="core.db"); ap.add_argument("--tun", help="TUN device name (needs root)")
    ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--token")
    ap.add_argument("--sip", default="0.0.0.0:5060", help="softswitch SIP bind for trunks (host:port)")
    ap.add_argument("--public-ip", help="address announced in SIP/SDP to trunks (NAT)")
    ap.add_argument("--no-voice", action="store_true")
    a = ap.parse_args(argv)
    from .core.core import Core
    from .identity.credential import Operator
    hp = lambda s: (s.rsplit(":", 1)[0], int(s.rsplit(":", 1)[1]))   # noqa: E731
    c = Core(Operator.load(a.operator), hp(a.n2), hp(a.n3), a.db, tun=a.tun)
    if not a.no_voice:
        from .voice.switch import Switch
        c.voice = Switch(c, sip_bind=hp(a.sip), public_ip=a.public_ip)
        print(f"voice: SIP trunks on {c.voice.sip.addr}, UE gateway {c.pool.gw}:5060", flush=True)
    print(f"core: network {c.op.net} ({c.op.name})  N2 {c.n2_addr}  N3 {c.upf.addr}", flush=True)
    _webui(c, None, a.host, a.port, a.token)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        c.close()
    return 0


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    comp, rest = sys.argv[1], sys.argv[2:]
    if comp == "op":
        from .identity.cli import op_main
        return op_main(rest)
    if comp == "sim":
        from .identity.cli import sim_main
        return sim_main(rest)
    if comp == "demo":
        return demo(rest)
    if comp == "core":
        return core(rest)
    if comp == "sdr":
        from .radio.sdr import main as sdr_main
        return sdr_main(rest)
    print(f"unknown component {comp}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
