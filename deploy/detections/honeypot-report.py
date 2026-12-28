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

# OpenCanary's event numbers, by thousands, and the ones that mean somebody tried
# to log in rather than only connected.
SERVICES = {2: "FTP", 3: "web", 4: "SSH", 5: "file share", 6: "Telnet", 7: "web proxy", 8: "MySQL", 9: "MSSQL",
            10: "TFTP", 11: "NTP", 12: "VNC", 13: "SNMP", 14: "RDP", 15: "SIP", 16: "Git", 17: "Redis",
            18: "TCP", 20: "MongoDB"}
LOGIN = {2000, 3001, 4002, 6001, 7001, 8001, 9001, 9002, 12001, 20001}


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
        svc = SERVICES.get(kind // 1000, "service %d" % kind)
        if 5001 <= kind <= 5005:
            svc = "port scan"
        elif kind == 9003:  # numbered with MSSQL, but it is a MySQL connection
            svc = "MySQL"
        # A connection to the file share that never opened a file is only visible as
        # a connection.
        if svc == "port scan" and str(e.get("dst_port")) == "445":
            svc = "file share"
        d = found.setdefault((src, svc), {"n": 0, "first": when, "last": when, "ports": set(), "files": [], "users": [], "login": False, "data": {}})
        d["n"] += 1
        d["first"], d["last"] = min(d["first"], when), max(d["last"], when)
        d["ports"].add(str(e.get("dst_port", "")))
        d["login"] |= kind in LOGIN
        data = e.get("logdata") if isinstance(e.get("logdata"), dict) else {}
        user = data.get("USERNAME") or data.get("USER")
        if user and str(user) not in d["users"]:
            d["users"].append(str(user))
        # Samba logs the share when it is connected to and the file when one is read.
        name = str(data.get("FILENAME") or "")
        if name and name != data.get("SHARENAME") and name not in d["files"]:
            d["files"].append(name)
        # Passwords tried are left out: a person who mistyped the host name may
        # have offered a real one.
        for k in ("PATH", "USERAGENT", "REMOTEVERSION", "SHARENAME"):
            if data.get(k):
                d["data"][k.lower()] = str(data[k])[:200]
    dets = []
    for (src, svc), d in found.items():
        what = "Honeypot ports probed" if svc == "port scan" else (
            "Login attempt on honeypot %s" % svc if d["login"] else
            "Honeypot files read" if d["files"] else "Honeypot %s opened" % svc)
        attrs = {"service": svc, "ports": ", ".join(sorted(d["ports"])[:20])}
        if d["users"]:
            attrs["user names tried"] = ", ".join(d["users"][:20])
        if d["files"]:
            attrs["files read"] = ", ".join(d["files"][:20])
        attrs.update(d["data"])
        dets.append({"id": hashlib.sha256(("%s|%s" % (src, svc)).encode()).hexdigest()[:40],
                     "severity": "critical" if d["login"] or d["files"] else "high",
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
