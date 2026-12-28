#!/usr/bin/env python3
"""provenance-filescan: keep an inventory of the executable files on this host and
check every one of them, once, against known malware.

  filescan.py run            scan what is new or changed, and everything again after
                             the rules change; write the report Provenance reads
  filescan.py update-rules [--force]
                             fetch the current YARA Forge core rules, unless the
                             ones here are less than two days old

Nothing leaves the host. Files are identified by SHA-256, so identical content is
scanned once however many copies there are. Files that belong to a Debian package
are also compared with the checksum the package recorded, which catches a system
program that was replaced.
"""
import fcntl, hashlib, io, json, os, re, shutil, sqlite3, stat, subprocess, sys, tempfile, time, urllib.request, zipfile
from datetime import datetime, timezone

BASE = os.environ.get("FILESCAN_BASE", "/var/lib/provenance/filescan")
REPORT_DIR = os.environ.get("FILESCAN_REPORT_DIR", "/var/lib/provenance/detections")
CONF = os.environ.get("FILESCAN_CONF", "/etc/provenance-filescan")
DPKG = os.environ.get("FILESCAN_DPKG", "/var/lib/dpkg/info")
ROOT = os.environ.get("FILESCAN_ROOT", "/")
RULES_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
RULES = os.path.join(BASE, "rules.yac")
RULES_META = os.path.join(BASE, "rules.json")
VAULT = os.path.join(BASE, "vault")

MAX_SIZE = 64 << 20
MAX_AGE = 3 * 86400            # Provenance calls the scanner overdue after this
BUDGET = int(os.environ.get("FILESCAN_BUDGET", 4 * 3600))
BATCH = 400
VAULT_FILE, VAULT_TOTAL = 50 << 20, 1 << 30
EXTS = {".so", ".ko", ".php", ".phtml", ".jsp", ".jspx", ".war", ".jar", ".py", ".pl", ".rb", ".sh", ".js",
        ".exe", ".dll", ".sys", ".ps1", ".vbs", ".bat", ".elf", ".bin", ".service", ".timer"}
HOT = ("/tmp/", "/var/tmp/", "/dev/shm/", "/etc/cron", "/var/spool/cron/", "/etc/init.d/", "/etc/profile.d/")
LOCAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "tmpfs"}
SKIP = ["/proc", "/sys", "/run", "/mnt", "/media", BASE]
SELFTEST = "PROVENANCE-FILESCAN-" + "SELFTEST-4c1f"  # in two parts, or this file would match its own rule
SELFTEST_RULE = 'rule PROV_SelfTest { strings: $a = "%s" condition: $a }\n' % SELFTEST


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")


def skips():
    out = list(SKIP)
    try:
        with open(os.path.join(CONF, "exclude")) as f:
            out += [l.strip().rstrip("/") for l in f if l.strip().startswith("/")]
    except FileNotFoundError:
        pass
    # Filesystems that are not this host's own disks: network shares, container
    # views (their layers are scanned where they are stored), pseudo filesystems.
    if ROOT == "/":
        with open("/proc/self/mounts") as f:
            for l in f:
                _, mnt, fs = l.split()[:3]
                mnt = mnt.encode().decode("unicode_escape")
                if fs not in LOCAL_FS and mnt != "/":
                    out.append(mnt.rstrip("/"))
    return set(out)


def wanted(path, name, st):
    if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= MAX_SIZE or "\n" in path:
        return False
    if st.st_mode & 0o111 or os.path.splitext(name)[1].lower() in EXTS or ".so." in name or ".ko." in name:
        return True
    return path.startswith(HOT)


def walk(skip):
    stack = [ROOT]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir():
                            if e.path not in skip:
                                stack.append(e.path)
                        else:
                            st = e.stat(follow_symlinks=False)
                            if wanted(e.path, e.name, st):
                                yield e.path, st
                    except OSError:
                        continue
        except OSError:
            continue


def package_sums():
    """path -> set of MD5s the installed packages recorded for it."""
    sums = {}
    diverted = {}
    try:
        with open(os.path.join(os.path.dirname(DPKG), "diversions")) as f:
            l = f.read().split("\n")
        for i in range(0, len(l) - 2, 3):
            diverted[l[i]] = l[i + 1]
    except OSError:
        pass
    try:
        names = os.listdir(DPKG)
    except OSError:
        return sums
    for n in names:
        if not n.endswith(".md5sums"):
            continue
        with open(os.path.join(DPKG, n), errors="surrogateescape") as f:
            for line in f:
                md5, _, p = line.rstrip("\n").partition("  ")
                p = "/" + p
                for q in {p, diverted.get(p, p)}:
                    # /bin and /lib are links into /usr; dpkg records either spelling.
                    if re.match(r"/(bin|sbin|lib|lib64)/", q):
                        q = "/usr" + q
                    sums.setdefault(ROOT.rstrip("/") + q, set()).add(md5)
    return sums


def digest(path):
    a, b = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            a.update(chunk)
            b.update(chunk)
    return a.hexdigest(), b.hexdigest()


def database():
    c = sqlite3.connect(os.path.join(BASE, "inventory.db"))
    # The service may write only its own directory, so SQLite has nowhere on disk for
    # the scratch files of a large sort.
    c.execute("PRAGMA temp_store=MEMORY")
    c.executescript("""
      CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, sig TEXT, sha TEXT, md5 TEXT, first_seen REAL, run INTEGER);
      CREATE INDEX IF NOT EXISTS files_sha ON files(sha);
      CREATE TABLE IF NOT EXISTS content (sha TEXT PRIMARY KEY, rules TEXT, matches TEXT);
    """)
    return c


META = re.compile(r'(\w+)=(?:"((?:[^"\\]|\\.)*)"|([^,\]]+))')


def scan(paths):
    """Returns ({path: [match]}, {path that could not be scanned})."""
    with tempfile.NamedTemporaryFile("w", suffix=".list", dir=BASE, errors="surrogateescape") as f:
        f.write("\n".join(paths) + "\n")
        f.flush()
        p = subprocess.run(["yara", "-C", "-w", "-m", "-N", "-p", "2", "-a", "120", "--scan-list", RULES, f.name],
                           capture_output=True, text=True, errors="surrogateescape")
    known = set(paths)
    hits = {}
    for line in p.stdout.splitlines():
        rule, _, rest = line.partition(" ")
        # "RULE [metadata] /path": the path is whichever known one the line ends with.
        i = rest.rfind("] /")
        while i >= 0 and rest[i + 2:] not in known:
            i = rest.rfind("] /", 0, i)
        if i < 0:
            continue
        meta = {k: (a or b).replace('\\"', '"') for k, a, b in META.findall(rest[1:i])}
        hits.setdefault(rest[i + 2:], []).append({
            "rule": rule, "score": int(meta.get("score", "65")) if meta.get("score", "65").isdigit() else 65,
            "description": meta.get("description", ""), "reference": meta.get("reference", "")})
    failed = {q for q in paths if any(("scanning " + q + ":") in l for l in p.stderr.splitlines())}
    if p.returncode not in (0, 1) or (p.returncode and not failed and not hits):
        raise RuntimeError("yara failed: " + (p.stderr.strip().splitlines() or ["exit %d" % p.returncode])[-1][:300])
    return hits, failed


def self_test():
    """Prove the engine and rules detect something, so that finding nothing means it."""
    with tempfile.NamedTemporaryFile("w", dir=BASE, suffix=".selftest") as f:
        f.write(SELFTEST)
        f.flush()
        hits, _ = scan([f.name])
        if not any(m["rule"] == "PROV_SelfTest" for m in hits.get(f.name, [])):
            raise RuntimeError("self-test failed: the scanner did not detect its own test file")


def update_rules(force):
    try:
        with open(RULES_META) as f:
            age = time.time() - datetime.fromisoformat(json.load(f)["fetched"].replace("Z", "+00:00")).timestamp()
        if not force and age < 2 * 86400 and os.path.exists(RULES):
            return
    except (OSError, ValueError, KeyError):
        pass
    data = urllib.request.urlopen(RULES_URL, timeout=120).read(200 << 20)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        name = [n for n in z.namelist() if n.endswith(".yar")][0]
        text = z.read(name)
    count = len(re.findall(rb"^rule ", text, re.M))
    if count < 1000:
        raise RuntimeError("the downloaded rule set has only %d rules; keeping the old one" % count)
    with tempfile.TemporaryDirectory(dir=BASE) as t:
        src = [os.path.join(t, "core.yar"), os.path.join(t, "selftest.yar")]
        with open(src[0], "wb") as f:
            f.write(text)
        with open(src[1], "w") as f:
            f.write(SELFTEST_RULE)
        extra = os.path.join(CONF, "rules.d")
        if os.path.isdir(extra):
            src += sorted(os.path.join(extra, n) for n in os.listdir(extra) if n.endswith(".yar"))
        h = hashlib.sha256()
        for s in src:
            with open(s, "rb") as f:
                h.update(f.read())
        out = os.path.join(t, "rules.yac")
        subprocess.run(["yarac", "-w"] + src + [out], check=True, capture_output=True)
        os.replace(out, RULES)
    m = re.search(rb"Creation Date: (\S+)", text)
    with open(RULES_META + ".tmp", "w") as f:
        json.dump({"version": h.hexdigest()[:16], "count": count, "date": m.group(1).decode() if m else "", "fetched": now()}, f)
    os.replace(RULES_META + ".tmp", RULES_META)


def keep_copy(path, sha):
    """Keep a flagged file, so it can still be examined after it is deleted."""
    dst = os.path.join(VAULT, sha)
    try:
        if os.path.exists(dst) or os.path.getsize(path) > VAULT_FILE:
            return
        if sum(e.stat().st_size for e in os.scandir(VAULT)) > VAULT_TOTAL or shutil.disk_usage(VAULT).free < VAULT_TOTAL:
            return
        fd = os.open(dst + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o400)
        with os.fdopen(fd, "wb") as o, open(path, "rb") as i:
            shutil.copyfileobj(i, o)
        os.replace(dst + ".tmp", dst)
    except OSError:
        pass


def grade(matches, packaged):
    worst = max(m["score"] for m in matches)
    if packaged:
        return "low"
    if all(re.search(r"hacktool|_pua_|_hktl_|webshell_generic|suspicious|_susp_", m["rule"], re.I) for m in matches):
        return "medium"
    return "critical" if worst >= 90 else "high" if worst >= 75 else "medium"


def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def findings(c, sums):
    out = []
    known = set().union(*sums.values())
    for path, sha, md5, first, matches in c.execute(
            "SELECT f.path, f.sha, f.md5, f.first_seen, c.matches FROM files f JOIN content c USING (sha) WHERE c.matches <> '[]'"):
        ms = json.loads(matches)
        packaged = md5 in sums.get(path, ())
        # The same content somewhere else, such as in a container image, is the same
        # program. In a scratch directory it stays suspicious: that is where an
        # intruder puts a copy of a legitimate tool.
        copy = not packaged and md5 in known and not path.startswith(HOT)
        sev = grade(ms, packaged or copy)
        if sev != "low":
            keep_copy(path, sha)
        top = max(ms, key=lambda m: m["score"])
        detail = "\n".join("%s (score %d): %s" % (m["rule"], m["score"], m["description"]) for m in ms[:10])
        if packaged:
            detail += "\n\nThis file is part of an installed Debian package and is unchanged, so this is most likely a legitimate tool."
        elif copy:
            detail += "\n\nThis file is identical to one from a Debian package installed on this host, so this is most likely a legitimate tool."
        out.append({"id": "yara:" + hashlib.sha256((path + "\0" + sha).encode(errors="surrogateescape")).hexdigest()[:40],
                    "severity": sev, "title": "Matches " + top["rule"].replace("_", " "), "subject": path, "detail": detail,
                    "count": 1, "firstSeen": iso(first), "lastSeen": now(),
                    "attrs": {"sha256": sha, "reference": top["reference"], "rules matched": str(len(ms))}})
    for path, sha, md5, first in c.execute("SELECT path, sha, md5, first_seen FROM files"):
        want = sums.get(path)
        if not want or md5 in want:
            continue
        elf = is_elf(path)
        if elf:
            keep_copy(path, sha)
        out.append({"id": "pkg:" + hashlib.sha256((path + "\0" + sha).encode(errors="surrogateescape")).hexdigest()[:40],
                    "severity": "high" if elf else "medium",
                    "title": "System program changed" if elf else "Packaged script changed", "subject": path,
                    "detail": "This file was installed by a Debian package but its content no longer matches the package. "
                              "If nobody changed it on purpose, treat the host as compromised.",
                    "count": 1, "firstSeen": iso(first), "lastSeen": now(), "attrs": {"sha256": sha}})
    order = ["critical", "high", "medium", "low"]
    out.sort(key=lambda d: (order.index(d["severity"]), d["subject"]))
    return out


def write_report(error, stats, dets):
    os.makedirs(REPORT_DIR, exist_ok=True)
    body = {"schema": 1, "source": "filescan", "mode": "snapshot", "generatedAt": now(), "maxAgeSeconds": MAX_AGE,
            "error": error, "stats": stats, "detections": dets}
    text = json.dumps(body, ensure_ascii=True)
    while len(text) > 900_000 and body["detections"]:
        body["detections"] = body["detections"][:len(body["detections"]) * 3 // 4]
        body["error"] = "Too many findings to report them all."
        text = json.dumps(body, ensure_ascii=True)
    tmp = os.path.join(REPORT_DIR, ".filescan.tmp")
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o640)  # the directory is setgid to the account Provenance logs in with
    os.replace(tmp, os.path.join(REPORT_DIR, "filescan.json"))


def run():
    start = time.time()
    with open(RULES_META) as f:
        rules = json.load(f)
    self_test()
    c = database()
    run_id = int(start)
    skip = skips()
    new = 0
    for path, st in walk(skip):
        sig = "%d:%d:%d:%d" % (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
        row = c.execute("SELECT sig FROM files WHERE path=?", (path,)).fetchone()
        if row and row[0] == sig:
            c.execute("UPDATE files SET run=? WHERE path=?", (run_id, path))
            continue
        try:
            sha, md5 = digest(path)
        except OSError:
            continue
        new += 1
        c.execute("""INSERT INTO files VALUES (?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET
                     sig=excluded.sig, sha=excluded.sha, md5=excluded.md5, first_seen=excluded.first_seen, run=excluded.run""",
                  (path, sig, sha, md5, start, run_id))
        if new % 500 == 0:
            c.commit()
    c.execute("DELETE FROM files WHERE run<>?", (run_id,))
    c.execute("DELETE FROM content WHERE sha NOT IN (SELECT sha FROM files)")
    c.commit()

    todo = c.execute("""SELECT f.sha, min(f.path) FROM files f LEFT JOIN content c USING (sha)
                        WHERE c.sha IS NULL OR c.rules<>? GROUP BY f.sha ORDER BY c.sha IS NOT NULL""", (rules["version"],)).fetchall()
    scanned = failed = 0
    while todo and time.time() - start < BUDGET:
        batch, todo = todo[:BATCH], todo[BATCH:]
        by_path = {p: s for s, p in batch if os.path.exists(p)}
        if not by_path:
            continue
        hits, bad = scan(list(by_path))
        for p, s in by_path.items():
            if p in bad:
                failed += 1
                continue
            c.execute("INSERT INTO content VALUES (?,?,?) ON CONFLICT(sha) DO UPDATE SET rules=excluded.rules, matches=excluded.matches",
                      (s, rules["version"], json.dumps(hits.get(p, []))))
            scanned += 1
        c.commit()

    files, = c.execute("SELECT count(*) FROM files").fetchone()
    dets = findings(c, package_sums())
    stats = {"files watched": str(files), "new or changed": str(new), "scanned this run": str(scanned),
             "rules": "%d (%s)" % (rules["count"], rules["date"]), "took": "%d min" % ((time.time() - start) // 60)}
    if failed:
        stats["could not scan"] = str(failed)
    if todo:
        stats["still to scan"] = str(len(todo))
    old = (time.time() - datetime.fromisoformat(rules["fetched"].replace("Z", "+00:00")).timestamp()) / 86400
    write_report("The malware rules have not updated for %d days." % old if old > 21 else "", stats, dets)
    print(json.dumps(stats), len(dets), "findings")


def main():
    os.makedirs(VAULT, mode=0o700, exist_ok=True)
    os.chmod(BASE, 0o700)
    lock = open(os.path.join(BASE, "lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("already running")
        return 0
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "update-rules":
        update_rules("--force" in sys.argv)
        return 0
    if cmd != "run":
        print(__doc__)
        return 2
    try:
        run()
    except Exception as e:  # reported, so a broken scanner is visible and not merely quiet
        write_report("Scan failed: %s" % e, {}, [])
        raise
    return 0


if __name__ == "__main__":
    sys.exit(main())
