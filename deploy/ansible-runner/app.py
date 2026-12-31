"""Provenance — ansible-runner sidecar.

A small internal HTTP service the Provenance backend calls to validate and lint
Ansible playbooks. It keeps Python + Ansible out of the lean Go backend and
isolates the (eventual) execution blast radius in its own container.

Phase 1 exposes only host-safe operations — neither endpoint connects to any
managed host:
  GET  /healthz       liveness
  POST /syntax-check  ansible-playbook --syntax-check on the posted YAML
  POST /lint          ansible-lint on the posted YAML

Execution (POST /run, streaming) lands in Phase 2.
"""

import hmac
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
from typing import List

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

app = FastAPI(title="prov-ansible-runner", version="1")

log = logging.getLogger("prov-ansible-runner")

# Cap how long a validation/lint may run so a pathological file can't wedge the
# sidecar.
CHECK_TIMEOUT = int(os.environ.get("RUNNER_CHECK_TIMEOUT", "60"))
MAX_CONTENT = 1 << 20  # 1 MiB of YAML is plenty for a single playbook.

# M2: shared-secret authentication for the state-changing endpoints. The backend
# sends X-Runner-Token (sourced from PROV_ANSIBLE_RUNNER_TOKEN); the runner rejects
# any request whose token is missing or does not match. An EMPTY env var disables the
# check (dev / back-compat) but is logged loudly so it can't pass unnoticed in prod —
# the backend additionally refuses to boot in production without a >=16 byte token.
RUNNER_TOKEN = os.environ.get("PROV_ANSIBLE_RUNNER_TOKEN", "")
if not RUNNER_TOKEN:
    log.warning(
        "PROV_ANSIBLE_RUNNER_TOKEN is empty — the runner's execution/check endpoints "
        "are UNAUTHENTICATED (dev/back-compat mode). Set it in production."
    )


def _require_token(x_runner_token: str = Header(default="")):
    """FastAPI dependency: enforce the shared secret on protected endpoints."""
    if not RUNNER_TOKEN:
        return  # dev/back-compat: no token configured
    if not hmac.compare_digest(x_runner_token or "", RUNNER_TOKEN):
        raise HTTPException(status_code=401, detail="invalid or missing runner token")


class ContentRequest(BaseModel):
    content: str = ""


class CheckResult(BaseModel):
    ok: bool
    output: str


def _truncate(text: str, limit: int = 64_000) -> str:
    if len(text) > limit:
        return text[:limit] + "\n…(truncated)"
    return text


def _run_against_tempfile(argv_builder, content: str) -> CheckResult:
    """Write content to a temp playbook and run a checker command over it."""
    if len(content) > MAX_CONTENT:
        return CheckResult(ok=False, output="playbook is too large")

    workdir = tempfile.mkdtemp(prefix="fleet-pb-")
    try:
        path = os.path.join(workdir, "playbook.yml")
        with open(path, "w", encoding="utf-8") as fh:
            # Always end with a single newline so the trivial "no newline at end
            # of file" lint rule doesn't fire on pasted content.
            fh.write(content if content.endswith("\n") else content + "\n")
        argv = argv_builder(path, workdir)
        try:
            proc = subprocess.run(
                argv,
                cwd=workdir,
                capture_output=True,
                text=True,
                timeout=CHECK_TIMEOUT,
                # Never inherit credentials/agents; nothing here should reach a host.
                # HOME + XDG_CACHE_HOME point ansible-lint at a writable cache so it
                # doesn't warn about an unwritable project/cache directory.
                env={"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                     "HOME": workdir,
                     "XDG_CACHE_HOME": workdir,
                     "ANSIBLE_NOCOLOR": "1",
                     "ANSIBLE_LOCAL_TEMP": workdir,
                     "ANSIBLE_RETRY_FILES_ENABLED": "0"},
            )
        except subprocess.TimeoutExpired:
            return CheckResult(ok=False, output=f"timed out after {CHECK_TIMEOUT}s")
        except FileNotFoundError as exc:
            return CheckResult(ok=False, output=f"checker not available: {exc}")

        out = (proc.stdout or "") + (proc.stderr or "")
        out = out.strip() or ("OK" if proc.returncode == 0 else "(no output)")
        return CheckResult(ok=proc.returncode == 0, output=_truncate(out))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/syntax-check", response_model=CheckResult, dependencies=[Depends(_require_token)])
def syntax_check(req: ContentRequest):
    # `-i localhost,` gives an inline inventory so syntax-check never complains
    # about an empty hosts list; it still does not connect to anything.
    return _run_against_tempfile(
        lambda path, workdir: ["ansible-playbook", "--syntax-check", "-i", "localhost,", path],
        req.content,
    )


@app.post("/lint", response_model=CheckResult, dependencies=[Depends(_require_token)])
def lint(req: ContentRequest):
    # --project-dir gives ansible-lint a writable place for its cache (the temp
    # dir), silencing the "project directory not writable" warnings.
    return _run_against_tempfile(
        lambda path, workdir: [
            "ansible-lint", "--nocolor", "--parseable", "--project-dir", workdir, path,
        ],
        req.content,
    )


# --- execution -------------------------------------------------------------

class RunHost(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)
    name: str
    address: str
    user: str = "fleet"
    port: int = 22
    # How the FINAL hop to this host authenticates. "prov_cert" (default) uses the
    # run's Provenance certificate; "vault_ssh_key"/"vault_password" inject a per-host
    # vaulted credential so appliances that don't trust the Provenance CA still work. The
    # jump hop always uses the Provenance certificate.
    auth_method: str = "prov_cert"
    private_key: str = ""  # vault_ssh_key: this host's private key
    password: str = ""     # vault_password: this host's password
    # RouterOS API device: open a local TCP forward to api_port on this host through the
    # jump, so a community.routeros.api play (connection: local) can reach it — RouterOS's
    # SSH exec channel is unusable for automation. Injects prov_api_host/prov_api_port.
    api_tunnel: bool = False
    api_port: int = 8728


class RunRequest(BaseModel):
    # Accept the Go backend's camelCase keys (privateKey, jumpHost, …) while
    # keeping Pythonic field names.
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)

    playbook: str
    private_key: str = ""       # OpenSSH private key (the run credential)
    certificate: str = ""       # matching user certificate (authorized_keys form)
    hosts: List[RunHost] = []
    jump_host: str = ""         # host:port of the Provenance jump host
    jump_user: str = "fleet"
    check_mode: bool = False    # ansible --check (dry run)
    become: bool = True
    timeout_secs: int = 1800
    # OpenSSH known_hosts material built by the backend from its TOFU host-key pins
    # (jump host + every target). Written to a per-run file the ssh_config points at,
    # so host keys are verified instead of blindly accepted (H3).
    known_hosts: str = ""
    # Provenance's post-quantum key-exchange mode (off | prefer | require). Under
    # require this runner's OpenSSH client offers only the ML-KEM / sntrup hybrids,
    # to the jump host and every target, exactly as the backend's own gateway does:
    # a mode that held for the backend but not for playbook runs would not be one.
    pqc_mode: str = "off"


# Under require, the only key exchanges offered. Both names are hybrids; the
# runner's OpenSSH (Debian 13, 10.0) knows them all. prefer and off need no line:
# OpenSSH 10's default already puts ML-KEM first.
PQC_REQUIRE_KEX = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"


def _ndjson(obj) -> str:
    return json.dumps(obj) + "\n"


# H4 (defense in depth): every value that lands in the INI inventory or the ssh_config
# is validated against a strict allowlist before use, so even if the backend's boundary
# checks were bypassed a hostile name/address/user can't inject an Ansible variable
# (e.g. ansible_ssh_common_args -> ProxyCommand) or an ssh option. These mirror the
# backend's validHostname/validAddress/validSSHUser allowlists.
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_ADDRESS_RE = re.compile(r"^[A-Za-z0-9._:-]+$")  # colon for IPv6 literals
_USER_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _validate_targets(req: "RunRequest"):
    """Return an error string if any inventory/ssh_config value is unsafe, else None."""
    for h in req.hosts:
        if not _HOSTNAME_RE.match(h.name or ""):
            return f"invalid host name: {h.name!r}"
        if not _ADDRESS_RE.match(h.address or ""):
            return f"invalid host address: {h.address!r}"
        if not _USER_RE.match(h.user or ""):
            return f"invalid host user: {h.user!r}"
        if not (0 < h.port < 65536):
            return f"invalid host port for {h.name!r}: {h.port}"
    if not _USER_RE.match(req.jump_user or ""):
        return f"invalid jump user: {req.jump_user!r}"
    jhost, jport = _split_host_port(req.jump_host)
    if req.jump_host and not _ADDRESS_RE.match(jhost):
        return f"invalid jump host: {jhost!r}"
    if req.jump_host and not (0 < jport < 65536):
        return f"invalid jump port: {jport}"
    return None


def _split_host_port(hostport: str, default_port: int = 22):
    if ":" in hostport:
        h, _, p = hostport.rpartition(":")
        try:
            return h, int(p)
        except ValueError:
            return hostport, default_port
    return hostport, default_port


def _common(known_hosts_path: str, pqc_mode: str = "off") -> List[str]:
    # H3: verify host keys against the backend's TOFU pins instead of the old
    # StrictHostKeyChecking=no / UserKnownHostsFile=/dev/null bypass, which defeated
    # the product's host-key pinning. `accept-new` is the deliberate no-pin-yet policy:
    # a host already in the known_hosts file (i.e. pinned by the backend) is strictly
    # verified and a changed key is refused (MITM caught); a host with no pin is trusted
    # on first contact and recorded for the rest of the run, so its key can't change
    # mid-run either. Durable pinning stays the backend gateway's job.
    lines = [
        "    IdentitiesOnly yes",
        "    StrictHostKeyChecking accept-new",
        f"    UserKnownHostsFile {known_hosts_path}",
        "    ConnectTimeout 15",
    ]
    if pqc_mode == "require":
        lines.append(f"    KexAlgorithms {PQC_REQUIRE_KEX}")
    return lines + [""]


def _build_ssh_config(req: RunRequest, key_path: str, vault_key_paths: dict,
                      known_hosts_path: str) -> str:
    # A real ssh_config so BOTH hops authenticate correctly and command-line options
    # (which do NOT propagate to a ProxyJump's inner connection) aren't relied on. The
    # jump hop ALWAYS uses the Provenance certificate; the final hop uses the Provenance cert for
    # prov_cert hosts, or a per-host vaulted key/password for vaulted hosts. ssh_config
    # `Host` patterns match the ADDRESS ansible connects to (ansible_host), not the
    # inventory alias — so per-host stanzas and the catch-all key on the address.
    common = _common(known_hosts_path, (req.pqc_mode or "off").strip().lower())
    jhost, jport = _split_host_port(req.jump_host)
    lines = [
        "Host prov-jump",
        f"    HostName {jhost}",
        f"    Port {jport}",
        f"    User {req.jump_user}",
        f"    IdentityFile {key_path}",
    ] + common

    vaulted_addrs = []
    for h in req.hosts:
        if h.auth_method == "vault_ssh_key":
            vaulted_addrs.append(h.address)
            lines += [
                f"Host {h.address}",
                "    ProxyJump prov-jump",
                f"    IdentityFile {vault_key_paths[h.address]}",
            ] + common
        elif h.auth_method == "vault_password":
            vaulted_addrs.append(h.address)
            lines += [
                f"Host {h.address}",
                "    ProxyJump prov-jump",
                "    PubkeyAuthentication no",
                "    PreferredAuthentications password,keyboard-interactive",
                "    NumberOfPasswordPrompts 1",
            ] + common

    # Catch-all for prov_cert hosts — reached via the jump using the Provenance cert.
    # Exclude the jump alias and every vaulted address so they keep their own stanza.
    exclusions = " ".join(["!prov-jump"] + [f"!{a}" for a in vaulted_addrs])
    lines += [
        f"Host * {exclusions}",
        "    ProxyJump prov-jump",
        f"    IdentityFile {key_path}",
    ] + common
    return "\n".join(lines)


def _inv_quote(v: str) -> str:
    # Quote an inventory var value so passwords with spaces/specials parse safely.
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _build_inventory(req: RunRequest, ssh_config_path: str, vault_key_paths: dict) -> str:
    # Identity/keys for the default ssh connection are driven by the ssh_config (per-host
    # IdentityFile / auth), so no GLOBAL ansible_ssh_private_key_file is set — that would
    # force the Provenance key onto vaulted hosts too. Password hosts carry their secret as a
    # per-host var. A vaulted-key host ALSO gets an explicit per-host key file so the
    # network_cli connection (community.routeros / paramiko), which doesn't read the
    # ssh_config, can authenticate; it's the same key, so the raw/ssh path is unaffected.
    common = f"-F {ssh_config_path}"
    lines = ["[all]"]
    for i, h in enumerate(req.hosts):
        entry = f"{h.name} ansible_host={h.address} ansible_port={h.port} ansible_user={h.user}"
        if h.auth_method == "vault_password" and h.password:
            entry += f" ansible_password={_inv_quote(h.password)}"
        if h.auth_method == "vault_ssh_key" and h.address in vault_key_paths:
            entry += f" ansible_ssh_private_key_file={vault_key_paths[h.address]}"
        # RouterOS API host: expose the local port-forward endpoint the runner opens so a
        # community.routeros.api task (connection: local) can `hostname: {{ prov_api_host }}`
        # port: {{ prov_api_port }}` — reaching the device's API through the jump tunnel.
        if h.api_tunnel:
            entry += f" prov_api_host=127.0.0.1 prov_api_port={_api_local_port(i)}"
        # Privilege-escalation default is PER HOST: enrolled (prov_cert) Linux hosts run
        # under sudo as before, but a vaulted host is typically an appliance / network
        # device (router, switch) with no sudo, where forcing become breaks every task
        # ("timeout waiting for privilege escalation prompt"). So become defaults OFF for
        # vaulted hosts. A playbook can still opt a host in with an explicit `become: true`
        # (a play/task keyword overrides this inventory default).
        if req.become:
            escalate = h.auth_method in ("", "prov_cert")
            entry += " ansible_become=true" if escalate else " ansible_become=false"
        lines.append(entry)
    lines += [
        "",
        "[all:vars]",
        f"ansible_ssh_common_args={common}",
        # The network_cli connection (community.routeros etc.) uses paramiko/libssh, which
        # does NOT read the ssh_config ProxyJump — so give it an explicit ProxyCommand that
        # tunnels through the Provenance jump host (authenticated by the Provenance cert in the config).
        # Ignored by the default ssh connection, so raw/command tasks are unaffected.
        f"ansible_paramiko_proxy_command=ssh -F {ssh_config_path} -W %h:%p prov-jump",
    ]
    if req.become:
        lines += ["ansible_become_method=sudo"]
    return "\n".join(lines) + "\n"


def _api_local_port(index: int) -> int:
    # Deterministic per-host local forward port. MUST match between the inventory var
    # (prov_api_port) and the ssh -L setup — both enumerate req.hosts in the same order.
    return 18728 + index


def _wait_port(port: int, timeout_s: float) -> bool:
    import socket
    import time
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def _open_api_tunnels(req: RunRequest, ssh_config_path: str):
    # For each RouterOS-API host, open `ssh -L 127.0.0.1:<lp>:<device>:<apiport> -N prov-jump`
    # (reusing the prov-jump cert stanza) so a community.routeros.api play reaches the device's
    # API through the jump. Waits (bounded) for each forward to accept so ansible doesn't race it.
    # Returns (procs, notices).
    procs, notices = [], []
    for i, h in enumerate(req.hosts):
        if not h.api_tunnel:
            continue
        lp = _api_local_port(i)
        cmd = [
            "ssh", "-F", ssh_config_path, "-o", "ExitOnForwardFailure=yes",
            "-L", f"127.0.0.1:{lp}:{h.address}:{h.api_port}", "-N", "prov-jump",
        ]
        procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        if _wait_port(lp, 15):
            notices.append(f"[api tunnel: {h.name} -> {h.address}:{h.api_port} via 127.0.0.1:{lp}]")
        else:
            notices.append(f"[WARNING: api tunnel to {h.name} ({h.address}:{h.api_port}) did not come up]")
    return procs, notices


def _signal_run_group(proc, sig):
    # The run is spawned with start_new_session=True, so its process group id IS
    # the child's pid: one signal here reaches ansible-playbook AND every ssh
    # fork it leaves behind, instead of only the direct child.
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError):
        pass  # the group is already gone


def _stop_run(proc, grace_s: float = 5.0):
    """Stop a still-running playbook run -- whole group, so its ssh children die
    with it -- and reap the direct child so it cannot linger as a zombie."""
    _signal_run_group(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=grace_s)
    except subprocess.TimeoutExpired:
        _signal_run_group(proc, signal.SIGKILL)
        try:
            proc.wait(timeout=grace_s)
        except subprocess.TimeoutExpired:
            log.warning("run process %s ignored SIGKILL; leaving it to the init reaper", proc.pid)
            return
    # Whatever is still in the group ignored SIGTERM (an ssh stuck in an
    # uninterruptible wait): sweep it too. It was never our direct child -- its
    # parent (ansible-playbook) is gone -- so the container's init reaps it.
    _signal_run_group(proc, signal.SIGKILL)


def _terminate_and_reap(proc, grace_s: float = 5.0):
    """Stop a helper process (an api-tunnel ssh forward) and reap it whatever
    its state: an exited-but-unwaited child is a zombie just the same."""
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=grace_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=grace_s)
        except subprocess.TimeoutExpired:
            log.warning("tunnel process %s ignored SIGKILL", proc.pid)


def _stream_run(req: RunRequest):
    if not req.hosts:
        yield _ndjson({"done": True, "rc": 1, "error": "no target hosts"})
        return
    if len(req.playbook) > MAX_CONTENT:
        yield _ndjson({"done": True, "rc": 1, "error": "playbook is too large"})
        return
    # H4 defense in depth: refuse the run outright if any name/address/user that would
    # be written into the inventory / ssh_config is not on the strict allowlist.
    bad = _validate_targets(req)
    if bad:
        yield _ndjson({"done": True, "rc": 1, "error": bad})
        return

    workdir = tempfile.mkdtemp(prefix="fleet-run-")
    proc = None
    tunnels = []
    try:
        pb_path = os.path.join(workdir, "playbook.yml")
        inv_path = os.path.join(workdir, "inventory.ini")
        cfg_path = os.path.join(workdir, "ssh_config")
        kh_path = os.path.join(workdir, "known_hosts")
        key_path = os.path.join(workdir, "id")
        cert_path = os.path.join(workdir, "id-cert.pub")

        with open(pb_path, "w", encoding="utf-8") as fh:
            fh.write(req.playbook)
        # Private key must be 0600 or OpenSSH refuses it.
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(req.private_key if req.private_key.endswith("\n") else req.private_key + "\n")
        with open(cert_path, "w", encoding="utf-8") as fh:
            fh.write(req.certificate if req.certificate.endswith("\n") else req.certificate + "\n")
        # Per-host vaulted private keys (0600), keyed by the address ansible connects to.
        vault_key_paths = {}
        for i, h in enumerate(req.hosts):
            if h.auth_method == "vault_ssh_key" and h.private_key:
                vp = os.path.join(workdir, f"key_{i}")
                vfd = os.open(vp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(vfd, "w") as vfh:
                    vfh.write(h.private_key if h.private_key.endswith("\n") else h.private_key + "\n")
                vault_key_paths[h.address] = vp
        # ssh_config and inventory are 0600: the inventory embeds vaulted ansible_password
        # values and the ssh_config references the private-key paths. Match the 0600 the
        # key files themselves use, rather than the default (world-readable) umask.
        # Per-run known_hosts from the backend's TOFU pins (H3). accept-new appends any
        # unpinned host's first key here, so the file must be writable (0600, not
        # /dev/null). Verification against it is what replaces StrictHostKeyChecking=no.
        khfd = os.open(kh_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(khfd, "w", encoding="utf-8") as fh:
            kh = req.known_hosts or ""
            fh.write(kh if kh.endswith("\n") or kh == "" else kh + "\n")
        icfd = os.open(cfg_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(icfd, "w", encoding="utf-8") as fh:
            fh.write(_build_ssh_config(req, key_path, vault_key_paths, kh_path))
        ivfd = os.open(inv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(ivfd, "w", encoding="utf-8") as fh:
            fh.write(_build_inventory(req, cfg_path, vault_key_paths))

        # Open API port-forwards through the jump for any RouterOS-API hosts before the play.
        tunnels, tnotices = _open_api_tunnels(req, cfg_path)
        for n in tnotices:
            yield _ndjson({"line": n})

        argv = ["ansible-playbook", "-i", inv_path]
        if req.check_mode:
            argv.append("--check")
        argv.append(pb_path)
        # `timeout` makes the run self-terminate (rc 124) so a wedged play can't
        # hang the stream — same wrapper the backend uses for oscap.
        timeout = max(60, int(req.timeout_secs))
        argv = ["timeout", str(timeout)] + argv

        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": workdir,
            "ANSIBLE_NOCOLOR": "1",
            # H3: leave ansible's host-key checking ON. Setting it False makes ansible
            # inject `-o StrictHostKeyChecking=no` on the ssh command line, which would
            # override the accept-new + known_hosts policy in our ssh_config. With it
            # True, ansible defers to the ssh_config the inventory points at (-F).
            "ANSIBLE_HOST_KEY_CHECKING": "True",
            # The paramiko-based network_cli path (community.routeros etc.) does NOT read
            # our ssh_config, and with host-key checking now on it would hard-fail on an
            # unknown appliance key. Auto-add gives it the same TOFU/accept-new behavior:
            # unknown keys are recorded, a CHANGED key is still refused (BadHostKey).
            "ANSIBLE_PARAMIKO_HOST_KEY_AUTO_ADD": "True",
            "ANSIBLE_RETRY_FILES_ENABLED": "0",
            # Connection (and become-prompt) timeout. The default (~12s incl. ansible's
            # padding) is too tight for hosts reached over the WG overlay: one lost
            # packet puts the established stream into TCP retransmission backoff
            # (1+2+4+8s...), so a momentary blip surfaces as "Timeout (12s) waiting for
            # privilege escalation prompt" and fails the host. 30s rides out a single
            # retransmit cycle; ConnectTimeout in the generated ssh_config still bounds
            # the initial TCP connect.
            "ANSIBLE_TIMEOUT": os.environ.get("PROV_ANSIBLE_TIMEOUT", "30"),
            "ANSIBLE_LOCAL_TEMP": workdir,
            # Find the build-time installed collections (community.routeros etc.) even
            # though HOME is the ephemeral workdir.
            "ANSIBLE_COLLECTIONS_PATH": "/usr/share/ansible/collections",
            "ANSIBLE_FORCE_COLOR": "0",
            "PYTHONUNBUFFERED": "1",
        }
        if req.check_mode:
            yield _ndjson({"line": "[check mode — no changes will be made]"})

        proc = subprocess.Popen(
            argv, cwd=workdir, env=env, text=True, bufsize=1,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            # Own session/process group: ansible-playbook's ssh forks share it,
            # so cleanup can stop the WHOLE run with one killpg -- and a
            # timed-out or disconnected run cannot leave ssh processes
            # orphaned onto the container's PID 1, which never reaps them.
            start_new_session=True,
        )
        for line in iter(proc.stdout.readline, ""):
            yield _ndjson({"line": line.rstrip("\n")})
        proc.wait()
        rc = proc.returncode
        msg = f"run timed out after {timeout}s" if rc == 124 else ""
        yield _ndjson({"done": True, "rc": rc, "error": msg})
    except Exception as exc:  # noqa: BLE001 — report any failure to the caller
        yield _ndjson({"done": True, "rc": 1, "error": f"runner error: {exc}"})
    finally:
        # One cleanup path for every way the stream can end -- normal
        # completion, an error, or the client going away (GeneratorExit skips
        # `except Exception`). A child the runner does not wait() for stays a
        # zombie for the life of the container (CPython does not reap it on
        # GC), and a run left going after its stream is gone keeps working --
        # and forking ssh -- with nobody reading it.
        if proc is not None:
            if proc.poll() is None:
                _stop_run(proc)
            elif proc.returncode == 124:
                # `timeout` fired: ansible-playbook is gone, but its ssh
                # children can be orphaned in the group and still running.
                # Sweep them; the init reaps whatever is left of them.
                _signal_run_group(proc, signal.SIGKILL)
        for tp in tunnels:
            _terminate_and_reap(tp)
        shutil.rmtree(workdir, ignore_errors=True)


@app.post("/run", dependencies=[Depends(_require_token)])
def run(req: RunRequest):
    # NDJSON stream: {"line": "..."} per output line, then {"done": true, "rc": N}.
    return StreamingResponse(_stream_run(req), media_type="application/x-ndjson")
