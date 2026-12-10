"""Tests for the grype-scanner sidecar's normalization of grype output.

Run: make scanner-test  (or: python -m pytest deploy/grype-scanner)

Only the pure functions are covered here — the endpoints shell out to grype and to
a multi-hundred-megabyte vulnerability database, which is an integration concern.
The parsing is what silently returns the wrong thing.
"""

import app as appmod
from app import _best_cvss, _normalize, _packages_from_cyclonedx, _source_package


# Debian ships the kernel's userspace helpers from the `linux` source package, so
# grype resolves libcpupower1 -> linux and matches the whole kernel CVE list against
# it. Losing this field is what left 227 kernel CVEs filed under a CPU-frequency
# utility with nothing to group or relabel them by.
def test_source_package_from_upstreams():
    a = {"name": "libcpupower1", "version": "6.12.105-1",
         "upstreams": [{"name": "linux", "version": "6.12.105-1"}]}
    assert _source_package(a) == "linux"


def test_source_package_falls_back_to_dpkg_metadata():
    a = {"name": "libc6", "metadata": {"type": "DpkgMetadata", "source": "glibc"}}
    assert _source_package(a) == "glibc"


# upstreams wins when both are present: it is syft's current field and the one that
# stays correct when the dpkg source carries an explicit version ("linux (6.12.1)").
def test_source_package_prefers_upstreams_over_metadata():
    a = {"name": "libc6", "upstreams": [{"name": "glibc"}],
         "metadata": {"source": "glibc-stale"}}
    assert _source_package(a) == "glibc"


# rpm reports a source FILENAME, not a name. Trimming has to remove `.src.rpm` and
# then the version-release the filename carries — while leaving hyphenated package
# names intact, which a naive split on "-" destroys.
def test_source_package_trims_source_rpm_filename():
    assert _source_package({"metadata": {"sourceRpm": "glibc-2.39-5.el9.src.rpm"}}) == "glibc"
    assert _source_package(
        {"metadata": {"sourceRpm": "python3-setuptools-68.0-3.el9.src.rpm"}}
    ) == "python3-setuptools"


def test_source_package_absent_is_empty_not_an_error():
    assert _source_package({"name": "openssl"}) == ""
    assert _source_package({}) == ""
    # An upstream entry with a blank name must not win over the metadata fallback.
    assert _source_package({"upstreams": [{"name": "  "}],
                            "metadata": {"source": "openssl"}}) == "openssl"


# Distro sources carry a severity but usually no numeric CVSS; grype attaches the
# NVD record under relatedVulnerabilities. Preferring v3/v4 over v2 matters because
# the two scoring systems disagree by whole severity bands.
def test_best_cvss_prefers_v3_over_v2():
    score, vector = _best_cvss([
        {"version": "2.0", "metrics": {"baseScore": 10.0}, "vector": "AV:N/AC:L"},
        {"version": "3.1", "metrics": {"baseScore": 7.5}, "vector": "CVSS:3.1/AV:N"},
    ])
    assert score == 7.5
    assert vector == "CVSS:3.1/AV:N"


def test_best_cvss_survives_malformed_scores():
    assert _best_cvss([{"version": "3.1", "metrics": {"baseScore": "not-a-number"}}]) == (0.0, "")
    assert _best_cvss(None) == (0.0, "")


# A concrete fixed version means a fix exists whatever the tracker labelled it; an
# EMPTY version must keep the tracker's own distinction, because "not shipped yet"
# and "we will never fix this" are opposite answers to "is there work here".
def test_normalize_carries_fix_state_and_source():
    out = _normalize({"matches": [
        {"vulnerability": {"id": "CVE-1", "severity": "Critical",
                           "fix": {"versions": [], "state": "wont-fix"}},
         "artifact": {"name": "libcpupower1", "version": "6.12.105-1",
                      "upstreams": [{"name": "linux"}]}},
        {"vulnerability": {"id": "CVE-2", "severity": "High",
                           "fix": {"versions": ["8.5.0-1"], "state": "unknown"}},
         "artifact": {"name": "curl", "version": "8.4.0-1"}},
    ]})
    kernel, curl = out["findings"]
    assert kernel["fixState"] == "wont-fix"
    assert kernel["sourcePackage"] == "linux"
    assert curl["fixState"] == "fixed", "a concrete fixed version is a fix regardless of label"
    assert curl["fixedVersion"] == "8.5.0-1"
    assert curl["sourcePackage"] == ""


# A Go/npm/PyPI match is keyed on its GitHub advisory; the CVE it fixes is only in
# relatedVulnerabilities. Dropping it made "which hosts have CVE-X" answer "none"
# for every Go binary that had it.
def test_normalize_keeps_related_ids_as_aliases():
    out = _normalize({"matches": [
        {"vulnerability": {"id": "GHSA-49gw-vxvf-fc2g", "severity": "Medium"},
         "relatedVulnerabilities": [{"id": "CVE-2024-24790"}, {"id": "cve-2024-24790"},
                                    {"id": "GHSA-49gw-vxvf-fc2g"}, {"id": ""}],
         "artifact": {"name": "stdlib", "version": "go1.22.1"}},
        {"vulnerability": {"id": "CVE-2024-6387", "severity": "High"},
         "artifact": {"name": "openssh-server", "version": "1:9.2p1-2"}},
    ]})["findings"]
    assert out[0]["aliases"] == ["CVE-2024-24790"]
    assert out[1]["aliases"] == []


def test_normalize_empty_state_reads_as_unknown():
    out = _normalize({"matches": [
        {"vulnerability": {"id": "CVE-1", "severity": "Low", "fix": {}}, "artifact": {"name": "a"}},
    ]})
    assert out["findings"][0]["fixState"] == "unknown"


# --- /scan-image reference validation ----------------------------------------
#
# The reference reaches grype as a subprocess argument. There is no shell, so
# this is not about injection so much as about scanning the right thing: a
# reference that is not digest-pinned scans whatever a tag points at NOW, which
# is not necessarily what any host is running. A report about an image nobody
# runs is worse than no report, because it looks exactly like one that matters.

def test_image_ref_requires_a_digest():
    from app import IMAGE_REF
    sha = "a" * 64

    good = [
        f"nginx@sha256:{sha}",
        f"qmcgaw/gluetun@sha256:{sha}",
        f"ghcr.io/owner/app@sha256:{sha}",
        # A registry with a port is a normal reference and must be accepted.
        f"registry.example.com:5000/app@sha256:{sha}",
    ]
    for ref in good:
        assert IMAGE_REF.match(ref), f"should accept {ref}"

    bad = [
        "nginx",                       # no digest at all
        "nginx:1.25",                  # a tag moves; this is the whole point
        f"nginx@sha512:{sha}",         # only sha256 is what a registry gives us
        f"nginx@sha256:{'a' * 63}",    # truncated digest
        f"nginx@sha256:{'A' * 64}",    # digests are lowercase hex
        f"nginx@sha256:{sha} extra",   # trailing junk
        f"nginx;id@sha256:{sha}",      # shell metacharacters have no business here
        f"$(id)@sha256:{sha}",
        "",
    ]
    for ref in bad:
        assert not IMAGE_REF.match(ref), f"should reject {ref!r}"


# --- scratch-space cleanup ---------------------------------------------------
#
# The scanner's writable layer reached 7GB on this fleet, 6.6GB of it /tmp, with
# nothing in any log to say where the space had gone. The mechanism: a scan that
# exceeds GRYPE_SCAN_TIMEOUT is SIGKILLed by subprocess.run, so stereoscope's
# deferred cleanup never runs and the image layers it extracted stay forever. Each
# run now gets a TMPDIR removed in a finally, and this sweep clears anything an
# earlier version (or a hard crash) left behind.

import os
import time

from app import _sweep_scan_temp


def _tree(root, name, age_s, size=2048):
    d = os.path.join(root, name)
    os.makedirs(os.path.join(d, "layer"), exist_ok=True)
    f = os.path.join(d, "layer", "blob")
    with open(f, "wb") as fh:
        fh.write(b"\0" * size)
    old = time.time() - age_s
    os.utime(d, (old, old))
    return d


def test_sweep_removes_stale_trees_and_reports_what_it_freed(tmp_path):
    root = str(tmp_path)
    stale = _tree(root, "stereoscope-123", age_s=7200)
    syft = _tree(root, "syft-cataloger-456", age_s=7200)

    freed = _sweep_scan_temp(root=root, max_age=3600)

    assert not os.path.exists(stale)
    assert not os.path.exists(syft)
    assert freed >= 4096, "should report the bytes it reclaimed, not just delete"


def test_sweep_leaves_a_scan_that_is_still_running(tmp_path):
    """A running scan's directory is at most SCAN_TIMEOUT old. Deleting it would
    break a scan that is working, which is worse than the disk usage."""
    root = str(tmp_path)
    fresh = _tree(root, "prov-scan-inflight", age_s=60)

    _sweep_scan_temp(root=root, max_age=3600)

    assert os.path.exists(fresh), "swept a scan that was still running"


def test_sweep_ignores_anything_it_did_not_create(tmp_path):
    """/tmp is shared. Only the known prefixes are ours to delete."""
    root = str(tmp_path)
    other = _tree(root, "someone-elses-data", age_s=99999)

    _sweep_scan_temp(root=root, max_age=3600)

    assert os.path.exists(other), "deleted a directory belonging to something else"


def test_db_sweep_removes_an_abandoned_download_and_keeps_the_database(tmp_path, monkeypatch):
    """A killed `grype db update` leaves grype-db-download*/ beside the live
    database. The sweep takes the leftover and nothing else: not the schema
    directory holding the database in use, not a download still in progress."""
    import app as appmod
    root = str(tmp_path)
    leftover = _tree(root, "grype-db-download2084353696", age_s=30 * 86400)
    inflight = _tree(root, "grype-db-download55", age_s=60)
    live = _tree(root, "6", age_s=30 * 86400)
    monkeypatch.setattr(appmod, "DB_CACHE_DIR", root)

    assert appmod._sweep_db_downloads() >= 2048

    assert not os.path.exists(leftover)
    assert os.path.exists(inflight), "removed a download that was still running"
    assert os.path.exists(live), "removed the database in use"


def test_db_sweep_does_not_touch_scan_scratch(tmp_path):
    root = str(tmp_path)
    scan = _tree(root, "stereoscope-1", age_s=99999)
    _sweep_scan_temp(root=root, max_age=3600, prefixes=("grype-db-download",))
    assert os.path.exists(scan)


def test_packages_from_cyclonedx_keeps_packages_and_the_os_and_drops_files():
    doc = {"components": [
        {"type": "library", "name": "openssl", "version": "3.5.8-r0",
         "properties": [{"name": "syft:package:type", "value": "apk"}]},
        {"type": "library", "name": "busybox", "version": "1.37.0-r31",
         "properties": [{"name": "syft:package:type", "value": "apk"}]},
        {"type": "operating-system", "name": "alpine", "version": "3.24.2"},
        {"type": "file", "name": "/usr/bin/nginx"},
        {"type": "library", "name": "no-version",
         "properties": [{"name": "syft:package:type", "value": "apk"}]},
        {"type": "library", "name": "openssl", "version": "3.5.8-r0",
         "properties": [{"name": "syft:package:type", "value": "apk"}]},
    ]}
    got = _packages_from_cyclonedx(doc)
    assert got == [
        {"name": "busybox", "version": "1.37.0-r31", "type": "apk"},
        {"name": "openssl", "version": "3.5.8-r0", "type": "apk"},
        {"name": "alpine", "version": "3.24.2", "type": "os"},
    ]


def test_packages_from_cyclonedx_of_an_empty_report_is_empty():
    assert _packages_from_cyclonedx({}) == []


def test_db_status_is_cached_until_the_database_file_changes(tmp_path, monkeypatch):
    # grype db status re-verifies a ~2GB file: 6-8 seconds a call on production.
    db = tmp_path / "6" / "vulnerability.db"
    db.parent.mkdir()
    db.write_bytes(b"v1")
    monkeypatch.setattr(appmod, "DB_CACHE_DIR", str(tmp_path))
    appmod._forget_db_status()
    calls = []

    class Done:
        def __init__(self, out):
            self.returncode, self.stdout, self.stderr = 0, out, b""

    def fake_run(args, **kw):
        calls.append(args)
        return Done(("Built: %d" % len(calls)).encode())

    monkeypatch.setattr(appmod.subprocess, "run", fake_run)
    first = appmod._db_status_text()
    assert appmod._db_status_text() == first and len(calls) == 1, "an unchanged database must not be re-checked"

    db.write_bytes(b"v2 -- a new database")
    assert appmod._db_status_text() != first and len(calls) == 2, "a changed database must be re-checked"

    appmod._forget_db_status()
    appmod._db_status_text()
    assert len(calls) == 3, "an update or import clears the cached answer"


# --- memory: the OOM kills of 2026-10-02/03 ---------------------------------------
#
# grype cataloguing a large container image reached 1.9 GB RSS under a 2 GB container
# limit shared with a second scan, the kernel killed it, and the backend recorded the
# scan as `{"error":""}` -- because a SIGKILLed process writes nothing to stderr.

def test_killed_grype_is_reported_as_a_kill_not_an_empty_error():
    import subprocess as sp
    msg = appmod._grype_failure(sp.CompletedProcess([], -9, b"", b""))
    assert "SIGKILL" in msg and "memory" in msg
    msg = appmod._grype_failure(sp.CompletedProcess([], -15, b"", b""))
    assert "SIGTERM" in msg and "memory" not in msg
    assert appmod._grype_failure(sp.CompletedProcess([], 1, b"", b"")) == "grype exited 1 with no output"
    assert appmod._grype_failure(sp.CompletedProcess([], 1, b"", b"[0018] ERROR failed to catalog")) \
        == "[0018] ERROR failed to catalog"


def test_memory_budget_splits_the_cgroup_limit_across_concurrent_scans():
    two_gb = 2 << 30
    one = appmod.grype_memory_budget(two_gb, 1)
    two = appmod.grype_memory_budget(two_gb, 2)
    assert one == int(two_gb * 0.85) and two == one // 2
    assert appmod.grype_memory_budget(None, 2) is None, "no cgroup limit, no GOMEMLIMIT"
    assert appmod.grype_memory_budget(64 << 20, 1) is None, "a budget too small to run under is not set"


def test_cgroup_limit_is_read_from_v2_then_v1(monkeypatch, tmp_path):
    v2 = tmp_path / "memory.max"
    v1 = tmp_path / "memory.limit_in_bytes"
    monkeypatch.setattr(appmod, "CGROUP_MEMORY_MAX_FILES", (str(v2), str(v1)))
    assert appmod._cgroup_memory_limit() is None
    v1.write_text("9223372036854771712\n")          # cgroup v1's "unlimited"
    assert appmod._cgroup_memory_limit() is None
    v1.write_text("1073741824\n")
    assert appmod._cgroup_memory_limit() == 1 << 30
    v2.write_text("max\n")
    assert appmod._cgroup_memory_limit() is None
    v2.write_text("3221225472\n")
    assert appmod._cgroup_memory_limit() == 3 << 30


def test_every_grype_run_carries_the_memory_limit(monkeypatch, tmp_path):
    import asyncio
    seen = {}

    def fake_run(args, **kw):
        seen["env"] = kw.get("env", {})
        import subprocess as sp
        return sp.CompletedProcess(args, 0, b"{}", b"")

    monkeypatch.setattr(appmod.subprocess, "run", fake_run)
    monkeypatch.setattr(appmod, "SCAN_TMP_ROOT", str(tmp_path))
    monkeypatch.setitem(appmod.BASE_ENV, "GOMEMLIMIT", "1300MiB")
    asyncio.run(appmod._run_grype(["grype", "dir:/x", "-o", "json"], 10))
    assert seen["env"]["GOMEMLIMIT"] == "1300MiB"
    assert seen["env"]["GRYPE_DB_AUTO_UPDATE"] == "false"


class _Req:
    def __init__(self, headers):
        self.headers = headers


def test_scan_timeout_follows_the_request_within_bounds():
    """The backend sends the limit set in Settings; the scanner honours it, so
    raising it in Settings needs no change here, but never past its own ceiling."""
    assert appmod._scan_timeout(_Req({})) == appmod.SCAN_TIMEOUT
    assert appmod._scan_timeout(_Req({"x-scan-timeout": "3600"})) == 3600
    assert appmod._scan_timeout(_Req({"x-scan-timeout": "5"})) == 60
    assert appmod._scan_timeout(_Req({"x-scan-timeout": str(10**9)})) == appmod.SCAN_TIMEOUT_MAX
    assert appmod._scan_timeout(_Req({"x-scan-timeout": "soon"})) == appmod.SCAN_TIMEOUT


def test_stale_sweep_outlasts_the_longest_allowed_scan():
    """A scan may run for SCAN_TIMEOUT_MAX; the sweep must not remove it first."""
    assert appmod.STALE_TMP_AGE > appmod.SCAN_TIMEOUT_MAX
