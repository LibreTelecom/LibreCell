"""Identity command line.

Operator side (WISP / operator / community network):
    librecell op init   --name "My WISP"        -> operator.json (secret) + descriptor.json (public)
    librecell op issue  request.json --days 365 --dl 100 --ul 20 --roam <net>... -> credential.json
    librecell op list | revoke <sub> | trust partner-descriptor.json | descriptor

Device side:
    librecell sim init  --label phone1          -> softsim.json (secret) + request.json (public)
    librecell sim add   credential.json
    librecell sim learn descriptor.json
    librecell sim list | remove <net>
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys

from .credential import Operator, SoftSIM, verify_credential


def _read(path):
    with open(path) as f:
        return json.load(f)


def _write(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)


def _ts(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d")


def op_main(argv):
    ap = argparse.ArgumentParser(prog="librecell op")
    ap.add_argument("--file", default="operator.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init"); s.add_argument("--name", required=True)
    s.add_argument("--descriptor", default="descriptor.json")
    s = sub.add_parser("descriptor"); s.add_argument("--out", default="descriptor.json")
    s = sub.add_parser("issue"); s.add_argument("request")
    s.add_argument("--out", default="credential.json"); s.add_argument("--days", type=float, default=365)
    s.add_argument("--dl", type=float, help="downlink Mbit/s"); s.add_argument("--ul", type=float)
    s.add_argument("--quota-gb", type=float); s.add_argument("--roam", nargs="*", default=[])
    sub.add_parser("list")
    s = sub.add_parser("revoke"); s.add_argument("sub")
    s = sub.add_parser("trust"); s.add_argument("descriptor")
    a = ap.parse_args(argv)

    if a.cmd == "init":
        op = Operator.create(a.name, a.file)
        op.save()
        _write(a.descriptor, op.descriptor())
        print(json.dumps({"network_id": op.net, "operator": a.file, "descriptor": a.descriptor}))
        return 0
    op = Operator.load(a.file)
    if a.cmd == "descriptor":
        _write(a.out, op.descriptor())
        print(a.out)
    elif a.cmd == "issue":
        req = _read(a.request)
        plan = {k: v for k, v in (("dl_mbps", a.dl), ("ul_mbps", a.ul), ("quota_gb", a.quota_gb)) if v}
        cred = op.issue(req["key"], days=a.days, plan=plan, roam=a.roam, label=req.get("label", ""))
        _write(a.out, cred)
        print(json.dumps({"sub": cred["sub"], "exp": _ts(cred["exp"]), "file": a.out}))
    elif a.cmd == "list":
        print(f"network {op.net}  {op.name}  partners: {', '.join(op.partners) or '-'}")
        for s_id, r in op.issued.items():
            st = "REVOKED" if s_id in op.revoked else "active"
            print(f"  {s_id}  {st:8} exp {_ts(r['exp'])}  {r.get('label', '')}  {r.get('plan', {})}")
    elif a.cmd == "revoke":
        op.revoke(a.sub)
        print(f"revoked {a.sub}")
    elif a.cmd == "trust":
        op.trust(_read(a.descriptor))
        print(json.dumps(op.partners))
    return 0


def sim_main(argv):
    ap = argparse.ArgumentParser(prog="librecell sim")
    ap.add_argument("--file", default="softsim.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init"); s.add_argument("--label", default="")
    s.add_argument("--request", default="request.json")
    s = sub.add_parser("add"); s.add_argument("credential")
    s = sub.add_parser("learn"); s.add_argument("descriptor")
    sub.add_parser("list")
    s = sub.add_parser("remove"); s.add_argument("net")
    a = ap.parse_args(argv)

    if a.cmd == "init":
        sim = SoftSIM.create(a.label, a.file)
        sim.save()
        _write(a.request, sim.request())
        print(json.dumps({"device_key": sim.device_pub, "softsim": a.file, "request": a.request}))
        return 0
    sim = SoftSIM.load(a.file)
    if a.cmd == "add":
        sim.add(_read(a.credential))
    elif a.cmd == "learn":
        sim.learn_network(_read(a.descriptor))
    elif a.cmd == "remove":
        sim.remove(a.net)
    print(f"device key {sim.device_pub}")
    for c in sim.credentials:
        try:
            verify_credential(c)
            st = "valid"
        except Exception as e:
            st = str(e)
        print(f"  {c['net']}  {c['name']:16} sub {c['sub']}  exp {_ts(c['exp'])}  {st}"
              + (f"  roam: {','.join(c['roam'])}" if c.get("roam") else ""))
    for n, d in sim.networks.items():
        print(f"  known network {n}  {d['name']}")
    return 0
