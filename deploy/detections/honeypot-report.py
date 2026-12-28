#!/usr/bin/env python3
"""provenance-honeypot-report: turn OpenCanary's log into the report Provenance reads.

One detection per source address and service. OpenCanary writes one JSON object a
line; its own start-up messages carry no source address and are left out.
"""
import glob, hashlib, json, os, sys
from datetime import datetime, timedelta, timezone

LOG = os.environ.get("HONEYPOT_LOG", "/var/log/opencanary/opencanary.log")
OUT = os.environ.get("HONEYPOT_REPORT_DIR", "/var/lib/provenance/detections")
KEEP = timedelta(days=30)
IGNORE = set(os.environ.get("HONEYPOT_IGNORE", "").split())

SERVICES = {2000: "FTP", 3000: "web", 3001: "web", 4000: "SSH", 4001: "SSH", 4002: "SSH", 5000: "file share",
            5001: "port scan", 5002: "port scan", 5003: "port scan", 5004: "port scan", 5005: "port scan",
            6001: "Telnet", 6002: "Telnet", 7001: "web proxy", 8001: "MySQL", 9001: "MSSQL", 9002: "MSSQL",
            9003: "MSSQL", 10001: "TFTP", 11001: "NTP", 12001: "VNC", 13001: "SNMP", 14001: "RDP",
            15001: "SIP", 16001: "Git", 17001: "Redis", 18001: "TCP"}
LOGIN = {2000, 3001, 4002, 6001, 6002, 7001, 8001, 9001, 9002, 12001, 14001}


def lines():
    # Rotated files first, so a rotation loses nothing.
    for p in sorted(glob.glob(LOG + ".*"), key=os.path.getmtime) + [LOG]:
        if p.endswith(".gz"):
            continue
        try:
            with open(p, errors="replace") as f:
                yield from f
        except FileNotFoundError:
            pass


def main():
    now = datetime.now(timezone.utc)
    found = {}
    events = 0
    for line in lines():
        try:
            e = json.loads(line)
            src, kind = e.get("src_host", ""), int(e.get("logtype", 0))
            when = datetime.strptime(e["utc_time"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        if not src or src in IGNORE or now - when > KEEP:
            continue
        events += 1
        svc = SERVICES.get(kind, "service %d" % kind)
        d = found.setdefault((src, svc), {"n": 0, "first": when, "last": when, "ports": set(), "users": [], "login": False, "data": {}})
        d["n"] += 1
        d["first"], d["last"] = min(d["first"], when), max(d["last"], when)
        d["ports"].add(str(e.get("dst_port", "")))
        d["login"] |= kind in LOGIN
        data = e.get("logdata") if isinstance(e.get("logdata"), dict) else {}
        user = data.get("USERNAME")
        if user and str(user) not in d["users"]:
            d["users"].append(str(user))
        # Passwords tried are left out: a person who mistyped the host name may
        # have offered a real one.
        for k in ("PATH", "USERAGENT", "REMOTEVERSION", "FILENAME", "SHARENAME", "AUDITACTION"):
            if data.get(k):
                d["data"][k.lower()] = str(data[k])[:200]
    dets = []
    for (src, svc), d in found.items():
        what = "Port scan of the honeypot" if svc == "port scan" else (
            "Login attempt on honeypot %s" % svc if d["login"] else "Honeypot %s opened" % svc)
        attrs = {"service": svc, "ports": ", ".join(sorted(d["ports"])[:20])}
        if d["users"]:
            attrs["user names tried"] = ", ".join(d["users"][:20])
        attrs.update(d["data"])
        dets.append({"id": hashlib.sha256(("%s|%s" % (src, svc)).encode()).hexdigest()[:40],
                     "severity": "critical" if d["login"] or svc == "file share" else "high",
                     "title": what, "subject": src,
                     "detail": "Nothing legitimate uses this machine. Find out what runs at %s and why it connected." % src,
                     "count": d["n"], "firstSeen": d["first"].isoformat(), "lastSeen": d["last"].isoformat(), "attrs": attrs})
    dets.sort(key=lambda x: x["lastSeen"], reverse=True)
    alive = os.system("systemctl is-active --quiet opencanary") == 0
    body = {"schema": 1, "source": "honeypot", "mode": "events", "generatedAt": now.isoformat(), "maxAgeSeconds": 900,
            "error": "" if alive else "OpenCanary is not running, so nothing is being caught.",
            "stats": {"connections, last 30 days": str(events), "sources": str(len({k[0] for k in found}))},
            "detections": dets[:400]}
    out = os.path.join(OUT, "honeypot.json")
    try:
        with open(out) as f:
            old = json.load(f)
        # Rewriting an unchanged report every minute would make Provenance store it
        # every minute; refresh it only often enough to show this is still running.
        same = all(old.get(k) == body[k] for k in ("detections", "error"))
        if same and now - datetime.fromisoformat(old["generatedAt"]) < timedelta(minutes=5):
            return 0
    except (OSError, ValueError, KeyError):
        pass
    tmp = os.path.join(OUT, ".honeypot.tmp")
    with open(tmp, "w") as f:
        json.dump(body, f)
    os.chmod(tmp, 0o640)
    os.replace(tmp, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
