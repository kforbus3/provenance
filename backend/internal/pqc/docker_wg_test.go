package pqc

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// WireGuard pre-shared key, hub and host, over a real kernel WireGuard tunnel
// between two containers. Opt-in like the rest: PROV_PQC_DOCKER_TEST=1.

func (b *box) shIn(script, stdin string) string {
	b.t.Helper()
	cmd := exec.Command("docker", "exec", "-i", b.name, "sh", "-c", script)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		b.t.Fatalf("script failed: %v\n%s", err, out)
	}
	return string(out)
}

// deliver puts a secret on the box the way the service does: stdin to an
// unprivileged temp file, then a privileged move. Never on a command line.
func (b *box) deliver(dest, secret string) {
	b.t.Helper()
	unpriv, priv := SecretDeliveryScripts(dest)
	tmp := Marker(b.shIn(unpriv, secret), "PQC_TMP")
	if tmp == "" {
		b.t.Fatal("no temp path from delivery")
	}
	if out := b.sh(priv(tmp)); !strings.Contains(out, "PQC_DELIVERED") {
		b.t.Fatalf("deliver: %s", out)
	}
}

func waitReady(t *testing.T, b *box) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Minute)
	for {
		if _, err := b.try("test -f /ready"); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never ready", b.name)
		}
		time.Sleep(2 * time.Second)
	}
}

func startWGPair(t *testing.T) (hub, host *box, hostPub string) {
	t.Helper()
	netName := fmt.Sprintf("prov-pqc-wg-%d", time.Now().UnixNano())
	if out, err := exec.Command("docker", "network", "create", netName).CombinedOutput(); err != nil {
		t.Fatalf("network: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", netName).Run() })
	image := testImage(t, "debian:13")
	start := func(name string) *box {
		run := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--network", netName, "--cap-add", "NET_ADMIN",
			image, "sh", "-c", "touch /ready && sleep infinity")
		if out, err := run.CombinedOutput(); err != nil {
			t.Fatalf("docker run: %v: %s", err, out)
		}
		b := &box{t: t, name: name}
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
		return b
	}
	hub = start(fmt.Sprintf("prov-pqc-hub-%d", time.Now().UnixNano()))
	host = start(fmt.Sprintf("prov-pqc-host-%d", time.Now().UnixNano()))
	waitReady(t, hub)
	waitReady(t, host)

	// The hub, laid out the way the jump host is: wg0, peers persisted as fragments.
	hubPub := strings.TrimSpace(hub.sh(`umask 077; mkdir -p /etc/wireguard/peers; wg genkey > /etc/wireguard/privatekey
wg pubkey < /etc/wireguard/privatekey`))
	// The managed host, laid out the way hostWGScript leaves it: a wg-quick config.
	hostPub = strings.TrimSpace(host.sh(fmt.Sprintf(`umask 077; mkdir -p /etc/wireguard; wg genkey > /etc/wireguard/wgprov.key
PRIV=$(cat /etc/wireguard/wgprov.key)
printf '[Interface]\nAddress = 10.200.0.2/24\nPrivateKey = %%s\nListenPort = 51820\n[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = 10.200.0.1/32\nPersistentKeepalive = 25\n' "$PRIV" > /etc/wireguard/wgprov.conf
wg-quick up wgprov >/dev/null 2>&1
wg pubkey < /etc/wireguard/wgprov.key`, hubPub, hub.name)))
	hub.sh(fmt.Sprintf(`printf '[Peer]\nPublicKey = %s\nAllowedIPs = 10.200.0.2/32\n' > /etc/wireguard/peers/host-a.conf
ip link add wg0 type wireguard
wg set wg0 private-key /etc/wireguard/privatekey listen-port 51820
wg addconf wg0 /etc/wireguard/peers/host-a.conf
ip address add 10.200.0.1/24 dev wg0
ip link set wg0 up`, hostPub))
	if !tunnelUp(host) {
		t.Fatal("baseline tunnel never came up; nothing below would mean anything")
	}
	return hub, host, hostPub
}

func tunnelUp(host *box) bool {
	for i := 0; i < 10; i++ {
		if _, err := host.try("ping -c1 -W1 10.200.0.1"); err == nil {
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}

func pskOn(t *testing.T, b *box, iface string) string {
	t.Helper()
	return strings.TrimSpace(b.sh(fmt.Sprintf(`wg show %s preshared-keys | awk '{print $2}'`, iface)))
}

// stageWG runs a change's backup, delivers the key (if any) and stages it.
func stageWG(t *testing.T, b *box, backup string, c Change, key string) {
	t.Helper()
	if out := b.sh(backup); !strings.Contains(out, "PQC_BACKED_UP") {
		t.Fatalf("backup: %s", out)
	}
	if key != "" {
		b.deliver(PSKPath(c.Token), key)
	}
	stage, err := StageScript(c)
	if err != nil {
		t.Fatal(err)
	}
	if out := b.sh(stage); !strings.Contains(out, "PQC_STAGED") {
		t.Fatalf("stage: %s", out)
	}
}

func TestDockerWireGuardPSKRolloutAndRemoval(t *testing.T) {
	needDocker(t)
	hub, host, hostPub := startWGPair(t)
	psk, _ := GeneratePSK()

	// Hub first: from now on only the new key completes a NEW handshake; the
	// current session carries on, so nothing drops yet.
	jb, jc, err := JumpPSKChange("j-psk-0001", "wg0", "host-a", hostPub, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	stageWG(t, hub, jb, jc, psk)
	if st := waitState(t, hub, jc.Token, StateRunning); st.State != StateApplied {
		t.Fatalf("hub: %s %s", st.State, st.ApplyLog)
	}
	hb, hc, err := HostPSKChange("h-psk-0001", "wgprov", "10.200.0.1", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	stageWG(t, host, hb, hc, psk)
	st := waitState(t, host, hc.Token, StateRunning)
	if st.State != StateApplied || !strings.Contains(st.ApplyLog, "PQC_WG_HANDSHAKE=") {
		t.Fatalf("host: %s\n%s", st.State, st.ApplyLog)
	}
	if commit(t, host, hc.Token) != StateCommitted || commit(t, hub, jc.Token) != StateCommitted {
		t.Fatal("commit failed")
	}
	if pskOn(t, hub, "wg0") != psk || pskOn(t, host, "wgprov") != psk {
		t.Fatal("live keys do not match what was set")
	}
	if !strings.Contains(host.sh("cat /etc/wireguard/wgprov.conf"), "PresharedKey = "+psk) ||
		!strings.Contains(hub.sh("cat /etc/wireguard/peers/host-a.conf"), "PresharedKey = "+psk) {
		t.Fatal("key not persisted on both ends; a restart would drop it")
	}
	if !tunnelUp(host) {
		t.Fatal("tunnel down after a successful key change")
	}

	// And back off again.
	jb, jc, _ = JumpPSKChange("j-psk-0002", "wg0", "host-a", hostPub, 2*time.Minute)
	stageWG(t, hub, jb, jc, "")
	waitState(t, hub, jc.Token, StateRunning)
	hb, hc, _ = HostPSKChange("h-psk-0002", "wgprov", "10.200.0.1", 2*time.Minute)
	stageWG(t, host, hb, hc, "")
	if st := waitState(t, host, hc.Token, StateRunning); st.State != StateApplied {
		t.Fatalf("removal: %s\n%s", st.State, st.ApplyLog)
	}
	commit(t, host, hc.Token)
	commit(t, hub, jc.Token)
	if pskOn(t, hub, "wg0") != "(none)" || pskOn(t, host, "wgprov") != "(none)" {
		t.Fatalf("keys not removed: hub %q host %q", pskOn(t, hub, "wg0"), pskOn(t, host, "wgprov"))
	}
	if strings.Contains(host.sh("cat /etc/wireguard/wgprov.conf"), "PresharedKey") {
		t.Error("host config still carries a key")
	}
	if !tunnelUp(host) {
		t.Fatal("tunnel down after removing the key")
	}
}

// The failure the forced handshake exists to catch: the two ends disagree. The
// host's change must fail and undo itself, and once the hub's is undone too the
// tunnel is exactly as it was.
func TestDockerWireGuardMismatchedKeyRevertsBothEnds(t *testing.T) {
	needDocker(t)
	hub, host, hostPub := startWGPair(t)
	hubKey, _ := GeneratePSK()
	hostKey, _ := GeneratePSK()

	jb, jc, _ := JumpPSKChange("j-mis-0001", "wg0", "host-a", hostPub, 2*time.Minute)
	stageWG(t, hub, jb, jc, hubKey)
	waitState(t, hub, jc.Token, StateRunning)
	hb, hc, _ := HostPSKChange("h-mis-0001", "wgprov", "10.200.0.1", 2*time.Minute)
	stageWG(t, host, hb, hc, hostKey)
	st := waitState(t, host, hc.Token, StateRunning)
	if st.State != StateReverted || !strings.Contains(st.ApplyLog, "PQC_WG_NO_HANDSHAKE") {
		t.Fatalf("mismatched key ended %q:\n%s", st.State, st.ApplyLog)
	}
	if pskOn(t, host, "wgprov") != "(none)" {
		t.Fatal("host did not go back to its old (absent) key")
	}
	rs, _ := RevertNowScript(jc.Token)
	if got := ParseStatus(hub.sh(rs)).State; got != StateReverted {
		t.Fatalf("hub revert-now ended %q", got)
	}
	if pskOn(t, hub, "wg0") != "(none)" {
		t.Fatal("hub kept the new key")
	}
	if !tunnelUp(host) {
		t.Fatal("tunnel did not come back after both ends reverted")
	}
}

// A host enrolled before Provenance recorded WireGuard keys: the probe must name
// the host's key from the host itself — with the interface up, and from the
// private key in its config when it is down — and the jump host's existing
// peer-file check must accept that key and refuse any other.
func TestDockerProbeReportsWireGuardKeyTheJumpHostConfirms(t *testing.T) {
	needDocker(t)
	hub, host, hostPub := startWGPair(t)

	if got := ParseProbe(host.sh(ProbeScript("wgprov"))).WGPublicKey; got != hostPub {
		t.Fatalf("interface up: probe reported %q, host key is %q", got, hostPub)
	}
	host.sh("wg-quick down wgprov >/dev/null 2>&1; true")
	if got := ParseProbe(host.sh(ProbeScript("wgprov"))).WGPublicKey; got != hostPub {
		t.Fatalf("interface down: probe reported %q, host key is %q", got, hostPub)
	}
	if got := ParseProbe(hub.sh(ProbeScript("wgprov"))).WGPublicKey; got != "" {
		t.Fatalf("a box with no such interface reported key %q", got)
	}

	backup, _, err := JumpPSKChange("j-learn-0001", "wg0", "host-a", hostPub, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if out := hub.sh(backup); !strings.Contains(out, "PQC_BACKED_UP") {
		t.Fatalf("jump host refused the host's real key: %s", out)
	}
	other := strings.TrimSpace(hub.sh("wg genkey | wg pubkey"))
	backup, _, _ = JumpPSKChange("j-learn-0002", "wg0", "host-a", other, 2*time.Minute)
	if out, err := hub.try(backup); err == nil || !strings.Contains(out, "PQC_JUMP_PEER_KEY_MISMATCH") {
		t.Fatalf("jump host accepted a key its peer does not carry (err=%v): %s", err, out)
	}
}
