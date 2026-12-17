package sshgw

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/store"
)

func ed25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ecdsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// startKeyServer is an sshd holding the given host keys and accepting any client:
// the tests here are about which host key the server presents, not about login.
func startKeyServer(t *testing.T, keys ...ssh.Signer) string {
	t.Helper()
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	for _, k := range keys {
		cfg.AddHostKey(k)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer nc.Close()
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "no channels here")
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// pinnedGateway is a gateway that verifies host keys against pins, with addr
// already pinned to key -- the state a backend is in for a host it has reached
// before.
func pinnedGateway(t *testing.T, fips bool, addr string, key ssh.PublicKey) *Gateway {
	t.Helper()
	pins := newMemPins()
	if key != nil {
		pins.pins[knownhosts.Normalize(addr)] = store.HostKeyPin{
			Host: knownhosts.Normalize(addr), KeyLine: string(ssh.MarshalAuthorizedKey(key)), KeyType: key.Type(),
		}
	}
	return New(&config.Config{FIPSMode: fips}, nil, nil, nil, pins)
}

func dialVia(t *testing.T, g *Gateway, addr string) error {
	t.Helper()
	nc, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	cfg := g.pin(&ssh.ClientConfig{User: "prov", HostKeyCallback: g.hostKeyCallback(), Timeout: 5 * time.Second})
	c, _, _, err := g.handshake(nc, addr, cfg)
	if err == nil {
		_ = c.Close()
	}
	return err
}

// The v2.2.22 jump host outage. The jump host had only an ed25519 key, which the
// backend pinned; the rebuilt image added ECDSA and RSA keys. Go asks for ECDSA
// before ed25519, the server presented the ECDSA key, and every connection was
// refused as a host-key mismatch, so every host went offline. A host that gains
// key types is the same host; the pinned key must be the one asked for.
func TestAHostThatGainsKeyTypesStaysTrusted(t *testing.T) {
	pinned := ed25519Signer(t)
	addr := startKeyServer(t, ecdsaSigner(t), rsaSigner(t), pinned)
	g := pinnedGateway(t, false, addr, pinned.PublicKey())
	if err := dialVia(t, g, addr); err != nil {
		t.Fatalf("a host pinned on ed25519 that also has ECDSA and RSA keys was refused: %v", err)
	}
}

// The same under the FIPS profile, whose explicit list puts ECDSA P-256 first: a
// jump host pinned on its RSA key must still be asked for RSA.
func TestFIPSAsksForThePinnedKeyTypeWithinItsList(t *testing.T) {
	pinned := rsaSigner(t)
	addr := startKeyServer(t, ecdsaSigner(t), pinned, ed25519Signer(t))
	g := pinnedGateway(t, true, addr, pinned.PublicKey())
	if err := dialVia(t, g, addr); err != nil {
		t.Fatalf("FIPS: a host pinned on RSA that also has ECDSA was refused: %v", err)
	}
}

// Reordering must not turn a real key change into something else: a host whose
// pinned key is gone is still refused, with the message that says how to re-trust it.
func TestARebuiltHostIsStillRefusedWithTheRemedy(t *testing.T) {
	addr := startKeyServer(t, ecdsaSigner(t), ed25519Signer(t))
	g := pinnedGateway(t, false, addr, ed25519Signer(t).PublicKey()) // a key the server no longer has
	err := dialVia(t, g, addr)
	if err == nil {
		t.Fatal("a host presenting a different key was accepted")
	}
	if !strings.Contains(err.Error(), "does not match the pinned key") || !strings.Contains(err.Error(), "Trust new key") {
		t.Fatalf("refused, but without the re-trust remedy: %v", err)
	}
}

// First contact is untouched: no pin, no reordering, the normal TOFU negotiation.
func TestNoPinLeavesTheConfigAlone(t *testing.T) {
	g := pinnedGateway(t, false, "127.0.0.1:22", nil)
	cfg := &ssh.ClientConfig{}
	if got := g.preferPinnedHostKey("127.0.0.1:22", cfg); got != cfg || got.HostKeyAlgorithms != nil {
		t.Fatalf("an unpinned host's config was changed: %v", got.HostKeyAlgorithms)
	}
}

func TestPinnedFirstOrdering(t *testing.T) {
	def := defaultHostKeyAlgorithms()

	got := pinnedFirst(def, ssh.KeyAlgoED25519)
	if got[0] != ssh.KeyAlgoED25519 {
		t.Fatalf("ed25519 pin: first offered = %s", got[0])
	}
	if !sameSet(got, def) {
		t.Fatalf("reordering changed what is offered:\n got %v\nwant %v", got, def)
	}

	got = pinnedFirst(def, ssh.KeyAlgoRSA)
	if want := []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA}; !slices.Equal(got[:3], want) {
		t.Fatalf("RSA pin: first offered = %v, want %v", got[:3], want)
	}

	// The FIPS list holds no ed25519: nothing to reorder, and nothing is added to it.
	fips := []string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	if got := pinnedFirst(fips, ssh.KeyAlgoED25519); got != nil {
		t.Fatalf("FIPS list widened or reordered for an ed25519 pin: %v", got)
	}
	got = pinnedFirst(fips, ssh.KeyAlgoECDSA384)
	if want := []string{ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}; !slices.Equal(got, want) {
		t.Fatalf("FIPS ECDSA-384 pin: %v, want %v", got, want)
	}

	// A certificate algorithm presents a certificate, never the pinned plain key.
	if hostKeyFormat(ssh.CertAlgoED25519v01) != "" {
		t.Fatal("a certificate algorithm matched a plain-key pin")
	}
}

// The default set must be what x/crypto offers when a config names none, or
// reordering would quietly drop (or add) algorithms for every pinned host.
func TestDefaultHostKeyAlgorithmsMatchXCrypto(t *testing.T) {
	def := defaultHostKeyAlgorithms()
	for _, a := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA, ssh.CertAlgoED25519v01} {
		if !slices.Contains(def, a) {
			t.Errorf("default host-key algorithms lack %s", a)
		}
	}
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
