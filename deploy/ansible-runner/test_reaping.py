"""The runner reaps every child it spawns -- no zombies, no runs left going.

The production ansible-runner container had accumulated 500+ zombie processes:
children the runner spawned (ansible-playbook under `timeout`, the ssh forks it
orphans, the api-tunnel ssh forwards) that it killed or abandoned without
waiting for. CPython does NOT reap those on garbage collection, and nothing
else in the container did either (uvicorn is PID 1 and has no init), so every
timed-out, failed or disconnected run left one behind for the life of the
container.

These tests drive _stream_run the way StreamingResponse does -- iterate the
generator, and on client disconnect, close() it -- against a fake
ansible-playbook that records its pid (and a child's pid) in the run's workdir
so the test can prove the whole run is stopped and reaped afterwards. The fake
`timeout` execs the playbook command, so the pid the app holds IS the
playbook's, and the recorded child stands in for an orphaned ssh fork.

Run with `python test_reaping.py` (make ansible-runner-test). Linux only:
it inspects /proc and uses process groups.
"""
import ctypes
import glob
import json
import os
import signal
import subprocess
import tempfile
import time

import app  # noqa: E402  (needs fastapi+pydantic; make ansible-runner-test installs them)

# pids to SIGKILL at the end, so a failing run cannot leave a sleep 300 behind
_LEAKED = []


def _make_subreaper():
    # Orphans (the fake play's "ssh" child, once its parent dies) reparent to
    # THIS process instead of the container's PID-1 shell, so the test can reap
    # what the runner correctly stops but cannot wait for.
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(36, 1, 0, 0, 0)  # 36 = PR_SET_CHILD_SUBREAPER
    except OSError:
        pass


def _remember(pid):
    if pid:
        _LEAKED.append(pid)


def _cleanup():
    for pid in _LEAKED:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def _proc_state(pid):
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        return None  # gone: stopped AND reaped, the only clean end state


def _poll_state(pid, acceptable, deadline_s=6.0):
    end = time.time() + deadline_s
    state = _proc_state(pid)
    while state not in acceptable and time.time() < end:
        time.sleep(0.1)
        state = _proc_state(pid)
    return state


def _assert_reaped(pid, what, deadline_s=6.0):
    # A DIRECT child of the app: the app itself must wait() for it. Note this
    # never calls waitpid here -- reaping it from the test would hide the bug.
    state = _poll_state(pid, (None,), deadline_s)
    if state is not None:
        raise AssertionError(
            f"{what} (pid {pid}) is still '{state}' {deadline_s}s after the stream "
            f"ended -- the runner spawned it but never waited for it (a zombie)"
        )


def _assert_stopped(pid, what, deadline_s=6.0):
    # A GRANDCHILD (the run's ssh fork): the app cannot wait() for it -- once
    # its parent dies it belongs to the container's init (tini in production).
    # The contract here is that it is no longer RUNNING: gone, or dead waiting
    # for an init to reap it.
    state = _poll_state(pid, (None, "Z"), deadline_s)
    if state not in (None, "Z"):
        raise AssertionError(
            f"{what} (pid {pid}) is still running ('{state}') {deadline_s}s after "
            f"the stream ended -- the run outlived its stream"
        )
    try:
        os.waitpid(pid, os.WNOHANG)  # if it reparented to us, tidy it up
    except (ChildProcessError, InterruptedError):
        pass


def _shim(td, ansible_body):
    """A PATH full of fakes: `timeout` execs the playbook command (so the pid the
    app holds IS the playbook's), and the playbook is whatever the test needs."""
    shim = os.path.join(td, "shim")
    os.makedirs(shim, exist_ok=True)
    with open(os.path.join(shim, "timeout"), "w") as fh:
        fh.write('#!/bin/sh\nshift\nexec "$@"\n')
    with open(os.path.join(shim, "ansible-playbook"), "w") as fh:
        fh.write(ansible_body)
    for name in ("timeout", "ansible-playbook"):
        os.chmod(os.path.join(shim, name), 0o755)
    return shim


# The fake playbooks. HOME is the run's workdir, so they can leave their pids
# there for the test to find. "$HOME/ansible.pid" is this script itself;
# "sleeppid" is a child in the same process group -- an orphaned ssh, for the
# purposes of this test.
_PID_FILES = 'echo $$ > "$HOME/ansible.pid"\n(sleep 300 & echo $! > "$HOME/sleeppid.pid")\n'
FAKE_SLEEPER = "#!/bin/sh\n" + _PID_FILES + 'echo hello-from-fake-ansible\nexec sleep 300\n'
FAKE_TALKER = "#!/bin/sh\n" + _PID_FILES + 'echo one\necho two\necho three\necho four\nexec sleep 300\n'
FAKE_OK = '#!/bin/sh\necho $$ > "$HOME/ansible.pid"\necho ok\n'


class _Env:
    """Point PATH at the shim and TMPDIR at a fresh dir for the duration."""

    def __init__(self, ansible_body):
        self.td = tempfile.mkdtemp(prefix="reap-test-")
        self.shim = _shim(self.td, ansible_body)
        self.work = os.path.join(self.td, "work")
        os.makedirs(self.work)

    def __enter__(self):
        self._path = os.environ.get("PATH")
        self._tmp = os.environ.get("TMPDIR")
        # tempfile caches the temp dir at FIRST use, so the env var alone is not
        # enough if anything touched tempfile before this point: set the module
        # attribute too (that is what gettempdir() actually returns).
        self._tempdir = tempfile.tempdir
        os.environ["PATH"] = self.shim + os.pathsep + (self._path or "")
        os.environ["TMPDIR"] = self.work
        tempfile.tempdir = self.work
        return self

    def __exit__(self, *exc):
        if self._path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = self._path
        if self._tmp is None:
            os.environ.pop("TMPDIR", None)
        else:
            os.environ["TMPDIR"] = self._tmp
        tempfile.tempdir = self._tempdir
        return False

    def pids(self):
        found = glob.glob(os.path.join(self.work, "fleet-run-*"))
        assert len(found) == 1, found
        wd = found[0]
        with open(os.path.join(wd, "ansible.pid")) as fh:
            apid = int(fh.read())
        spid = None
        try:
            with open(os.path.join(wd, "sleeppid.pid")) as fh:
                spid = int(fh.read())
        except FileNotFoundError:
            pass  # a play that exits at once has no child to record
        _remember(apid)
        if spid:
            _remember(spid)
        return apid, spid


def _request():
    return app.RunRequest(
        playbook="- hosts: all\n  tasks: []\n",
        hosts=[app.RunHost(name="h1", address="10.0.0.1")],
    )


def test_disconnect_stops_and_reaps_the_run():
    # What StreamingResponse does when the browser goes away: the generator is
    # closed mid-stream. The run must die with it -- and be reaped, not left
    # running and then zombieing the container when it finishes on its own.
    with _Env(FAKE_SLEEPER) as env:
        gen = app._stream_run(_request())
        first = json.loads(next(gen))
        assert "line" in first, first
        apid, spid = env.pids()
        gen.close()
        _assert_reaped(apid, "ansible-playbook of a disconnected run")
        if spid:
            _assert_stopped(spid, "ssh-style child of a disconnected run")


def test_midstream_error_stops_and_reaps_the_run():
    # Any exception inside the stream: the run must be stopped, and the direct
    # child reaped. (kill() without wait() leaves a permanent zombie --
    # CPython does not clean it up on GC.)
    with _Env(FAKE_TALKER) as env:
        orig = app._ndjson
        calls = []

        def flaky(obj):
            calls.append(obj)
            if len(calls) == 3:
                raise RuntimeError("simulated stream failure")
            return orig(obj)

        app._ndjson = flaky
        try:
            pids = None
            last = None
            for chunk in app._stream_run(_request()):
                rec = json.loads(chunk)
                if pids is None and "line" in rec:
                    pids = env.pids()
                if rec.get("done"):
                    last = rec
        finally:
            app._ndjson = orig
        assert pids is not None, "the stream produced no output lines"
        assert last is not None and "simulated stream failure" in last.get("error", ""), last
        apid, spid = pids
        _assert_reaped(apid, "ansible-playbook of a failed run")
        if spid:
            _assert_stopped(spid, "ssh-style child of a failed run")


def test_normal_completion_reaps_the_run():
    # The happy path already waited for the run; keep it that way.
    with _Env(FAKE_OK) as env:
        pids = None
        last = None
        for chunk in app._stream_run(_request()):
            rec = json.loads(chunk)
            if pids is None and "line" in rec:
                pids = env.pids()
            last = rec
        assert last is not None and last.get("done") and last.get("rc") == 0, last
        _assert_reaped(pids[0], "ansible-playbook of a completed run")


def test_terminate_and_reap_stops_a_running_helper():
    # The api-tunnel ssh forwards get the same treatment: stopped and reaped.
    p = subprocess.Popen(["sleep", "300"])
    _remember(p.pid)
    app._terminate_and_reap(p)
    _assert_reaped(p.pid, "tunnel helper")


def test_terminate_and_reap_reaps_an_already_exited_helper():
    # A tunnel whose ssh already died on its own must still be waited for --
    # an exited-but-unwaited child is a zombie too.
    p = subprocess.Popen(["sleep", "0.1"])
    _remember(p.pid)
    time.sleep(0.4)
    app._terminate_and_reap(p)
    _assert_reaped(p.pid, "exited tunnel helper")


if __name__ == "__main__":
    _make_subreaper()
    try:
        test_disconnect_stops_and_reaps_the_run()
        test_midstream_error_stops_and_reaps_the_run()
        test_normal_completion_reaps_the_run()
        test_terminate_and_reap_stops_a_running_helper()
        test_terminate_and_reap_reaps_an_already_exited_helper()
        print("ok: ansible-runner subprocess reaping tests")
    finally:
        _cleanup()
