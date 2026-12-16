package sshgw

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
	princ "github.com/kforbus3/provenance/backend/internal/principals"
)

// A host older than OpenSSH 9.9 as Go sees it: no ML-KEM. (Its sntrup hybrid is
// invisible to Go, so it is not offered here either.)
var classicalOnly = []string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256}

func pqcGateway(t *testing.T, jumpAddr string, mode cryptoprofile.PQCMode) *Gateway {
	t.Helper()
	return New(&config.Config{
		JumpHost:            jumpAddr,
		JumpUser:            "fleet",
		SSHInsecureHostKeys: true,
		PQCMode:             string(mode),
	}, nil, nil, nil, nil)
}

type pqcFixture struct {
	ca         *testCA
	jumpCert   ssh.Signer
	hostCert   ssh.Signer
	jump       *sshdStub
	addr       string
	port       int
	hostTarget string
}

func newPQCFixture(t *testing.T, jumpKex, hostKex []string) pqcFixture {
	t.Helper()
	ca := newTestCA(t)
	hostID := uuid.New()
	managed := startSSHD(t, ca, map[string][]string{"fleet": {princ.Global, princ.Host(hostID)}}, false, hostKex...)
	jump := startSSHD(t, ca, map[string][]string{"fleet": {princ.Global}}, true, jumpKex...)
	h, p := splitHostPort(t, managed.addr)
	return pqcFixture{
		ca: ca, jump: jump, addr: h, port: p, hostTarget: managed.addr,
		jumpCert: ca.sign(t, "s", []string{princ.Global}),
		hostCert: ca.sign(t, "h", []string{princ.Global, princ.Host(hostID)}),
	}
}

// The failure require exists for, at the host hop: the session is refused rather
// than carried in classical, and the error names the cause and the remedy instead
// of x/crypto's bare "no common algorithm".
func TestRequireRefusesAClassicalHostAndSaysWhy(t *testing.T) {
	f := newPQCFixture(t, nil, classicalOnly)
	g := pqcGateway(t, f.jump.addr, cryptoprofile.PQCRequire)
	_, err := g.dialWithSigners(context.Background(), f.jumpCert, f.hostCert, f.addr, f.port, "fleet")
	if err == nil {
		t.Fatal("require reached a host that offers no post-quantum key exchange")
	}
	msg := err.Error()
	for _, want := range []string{"post-quantum key exchange is required", f.hostTarget, "OpenSSH 9.9", "no common algorithm"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not mention %q", msg, want)
		}
	}
	if strings.Contains(msg, "the jump host (") {
		t.Errorf("blamed the jump host for the managed host's refusal: %s", msg)
	}
}

// The same refusal at the jump hop names the jump host: that is the one machine
// every connection goes through, so the operator must know it is the culprit.
func TestRequireRefusesAClassicalJumpHostAndNamesIt(t *testing.T) {
	f := newPQCFixture(t, classicalOnly, nil)
	g := pqcGateway(t, f.jump.addr, cryptoprofile.PQCRequire)
	_, err := g.dialWithSigners(context.Background(), f.jumpCert, f.hostCert, f.addr, f.port, "fleet")
	if err == nil {
		t.Fatal("require reached a jump host that offers no post-quantum key exchange")
	}
	if !strings.Contains(err.Error(), "the jump host (") || !strings.Contains(err.Error(), "dial jump host") {
		t.Errorf("jump-hop refusal does not name the jump host: %v", err)
	}
}

// Both hops modern: the session is hybrid end to end, and the gateway records what
// each hop actually negotiated -- the evidence the readiness report shows.
func TestRequireRecordsMLKEMOnBothHops(t *testing.T) {
	f := newPQCFixture(t, nil, nil)
	g := pqcGateway(t, f.jump.addr, cryptoprofile.PQCRequire)
	conn, err := g.dialWithSigners(context.Background(), f.jumpCert, f.hostCert, f.addr, f.port, "fleet")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if k := ClientKEX(conn.Client); k != cryptoprofile.KexMLKEM768X25519 {
		t.Errorf("host hop negotiated %q", k)
	}
	if o := g.JumpKEX(); o.KEX != cryptoprofile.KexMLKEM768X25519 || !o.PostQuantum() {
		t.Errorf("jump hop recorded %+v", o)
	}
	if o, ok := g.ObservedKEX(f.hostTarget); !ok || o.KEX != cryptoprofile.KexMLKEM768X25519 {
		t.Errorf("host hop recorded %+v (found=%v)", o, ok)
	}
}

// prefer never costs reachability: a classical host is still reached, and recorded
// as classical, which is what puts it on the readiness list.
func TestPreferReachesAClassicalHostAndRecordsIt(t *testing.T) {
	f := newPQCFixture(t, nil, classicalOnly)
	g := pqcGateway(t, f.jump.addr, cryptoprofile.PQCPrefer)
	conn, err := g.dialWithSigners(context.Background(), f.jumpCert, f.hostCert, f.addr, f.port, "fleet")
	if err != nil {
		t.Fatalf("prefer must reach a classical host: %v", err)
	}
	defer conn.Close()
	o, ok := g.ObservedKEX(f.hostTarget)
	if !ok || o.PostQuantum() || o.KEX != ssh.KeyExchangeCurve25519 {
		t.Errorf("recorded %+v for a classical host", o)
	}
	if !g.JumpKEX().PostQuantum() {
		t.Errorf("jump hop should have been hybrid: %+v", g.JumpKEX())
	}
}

// The mode is read at each dial, so a change in Settings applies to the next
// connection without a restart.
func TestModeIsReadLiveAtEachDial(t *testing.T) {
	f := newPQCFixture(t, nil, classicalOnly)
	cfg := &config.Config{JumpHost: f.jump.addr, JumpUser: "fleet", SSHInsecureHostKeys: true, PQCMode: "prefer"}
	g := New(cfg, nil, nil, nil, nil)
	conn, err := g.dialWithSigners(context.Background(), f.jumpCert, f.hostCert, f.addr, f.port, "fleet")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	cfg.PQCMode = "require"
	if _, err := g.dialWithSigners(context.Background(), f.jumpCert, f.hostCert, f.addr, f.port, "fleet"); err == nil {
		t.Fatal("switching to require did not take effect on the next dial")
	}
}
