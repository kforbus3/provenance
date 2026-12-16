package cryptoprofile

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// negotiate runs a real SSH handshake between a client configured by the profile
// and mode and an in-process server offering serverKex (nil = the library default),
// and returns the key exchange the CLIENT says was agreed.
//
// Asserting on the list a config carries proves nothing about the wire: the
// question is what two SSH implementations agree on, so that is what this checks.
func negotiate(t *testing.T, p Profile, mode PQCMode, serverKex []string) (string, error) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	scfg := &ssh.ServerConfig{NoClientAuth: true}
	scfg.KeyExchanges = serverKex
	scfg.AddHostKey(signer)

	// A real socket, not net.Pipe: both ends write their version line first, and a
	// synchronous pipe deadlocks on that.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		b, err := ln.Accept()
		if err != nil {
			return
		}
		defer b.Close()
		conn, chans, reqs, err := ssh.NewServerConn(b, scfg)
		if err != nil {
			_ = b.Close()
			return
		}
		go ssh.DiscardRequests(reqs)
		go func() {
			for ch := range chans {
				_ = ch.Reject(ssh.Prohibited, "no")
			}
		}()
		_ = conn.Wait()
	}()

	ccfg := &ssh.ClientConfig{
		User:            "t",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		// The server is pinned to Ed25519; a FIPS-pinned client would refuse it for a
		// reason that has nothing to do with key exchange.
		Timeout: 5 * time.Second,
	}
	p.ApplySSHClientConfigPQC(ccfg, mode)
	ccfg.HostKeyAlgorithms = nil
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_ = a.SetDeadline(time.Now().Add(10 * time.Second))
	c, _, _, err := ssh.NewClientConn(a, "pipe", ccfg)
	if err != nil {
		return "", err
	}
	defer c.Close()
	am, ok := c.(ssh.AlgorithmsConnMetadata)
	if !ok {
		t.Fatal("client conn does not expose negotiated algorithms")
	}
	return am.Algorithms().KeyExchange, nil
}

// What a Debian 13 sshd offers (OpenSSH 10.0 default), less the sntrup names Go
// cannot speak.
var openSSH10Kex = []string{KexMLKEM768X25519, ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384}

// What an OpenSSH older than 9.9 offers Go: no ML-KEM (Debian 12, Ubuntu 22.04/24.04,
// RHEL 9). Its sntrup hybrid is invisible to Go, so to Provenance it is classical.
var classicalKex = []string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384}

func TestPreferNegotiatesMLKEMWithAModernHost(t *testing.T) {
	for _, fips := range []bool{false, true} {
		got, err := negotiate(t, For(fips), PQCPrefer, openSSH10Kex)
		if err != nil {
			t.Fatalf("fips=%v: %v", fips, err)
		}
		if got != KexMLKEM768X25519 {
			t.Errorf("fips=%v prefer negotiated %q with a host offering ML-KEM; want %s", fips, got, KexMLKEM768X25519)
		}
	}
}

func TestPreferFallsBackToClassicalWithAnOldHost(t *testing.T) {
	got, err := negotiate(t, For(false), PQCPrefer, classicalKex)
	if err != nil {
		t.Fatalf("prefer must still reach a host without ML-KEM: %v", err)
	}
	if IsPQKex(got) {
		t.Errorf("negotiated %q with a classical-only host", got)
	}
	// FIPS prefer falls back to the FIPS curves, never X25519.
	got, err = negotiate(t, For(true), PQCPrefer, classicalKex)
	if err != nil {
		t.Fatalf("FIPS prefer must still reach a host without ML-KEM: %v", err)
	}
	if got != ssh.KeyExchangeECDHP256 {
		t.Errorf("FIPS prefer fell back to %q; want ecdh-sha2-nistp256", got)
	}
}

// The failure require exists to produce: a host that cannot do ML-KEM is refused at
// the handshake, not quietly spoken to in classical.
func TestRequireRefusesAClassicalHost(t *testing.T) {
	for _, fips := range []bool{false, true} {
		got, err := negotiate(t, For(fips), PQCRequire, classicalKex)
		if err == nil {
			t.Fatalf("fips=%v require negotiated %q with a classical-only host; it must refuse", fips, got)
		}
		if !strings.Contains(err.Error(), "no common algorithm for key exchange") {
			t.Errorf("fips=%v: unexpected error %v", fips, err)
		}
	}
	got, err := negotiate(t, For(false), PQCRequire, openSSH10Kex)
	if err != nil || got != KexMLKEM768X25519 {
		t.Fatalf("require with a modern host: kex=%q err=%v", got, err)
	}
}

// off must be what Provenance did before this file existed. Outside FIPS that is the
// library default, which already prefers ML-KEM -- this pins that, so a library
// update that stops doing it is noticed rather than silently making every session
// classical.
func TestOffIsTheLibraryDefaultAndItPrefersMLKEM(t *testing.T) {
	if k := For(false).SSHKeyExchanges(PQCOff); k != nil {
		t.Fatalf("off outside FIPS must leave the library default; got %v", k)
	}
	got, err := negotiate(t, For(false), PQCOff, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != KexMLKEM768X25519 {
		t.Errorf("x/crypto's default no longer negotiates ML-KEM first (got %q); prefer's explicit list and this "+
			"package's docs both assume it does", got)
	}
	// FIPS off is the classical pin, unchanged.
	if k := For(true).SSHKeyExchanges(PQCOff); !slices.Equal(k, []string{ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384}) {
		t.Errorf("FIPS off changed: %v", k)
	}
	got, err = negotiate(t, For(true), PQCOff, openSSH10Kex)
	if err != nil || IsPQKex(got) {
		t.Errorf("FIPS off negotiated %q (err %v); it is the classical pin", got, err)
	}
}

func TestEveryNameInPreferIsSupportedByTheLibrary(t *testing.T) {
	supported := append(ssh.SupportedAlgorithms().KeyExchanges, ssh.InsecureAlgorithms().KeyExchanges...)
	for _, fips := range []bool{false, true} {
		for _, k := range For(fips).SSHKeyExchanges(PQCPrefer) {
			if !slices.Contains(supported, k) {
				t.Errorf("fips=%v prefer names %q, which x/crypto does not implement (it would be ignored)", fips, k)
			}
		}
	}
}

func TestParsePQCMode(t *testing.T) {
	for in, want := range map[string]PQCMode{"": PQCOff, "off": PQCOff, "Prefer": PQCPrefer, " require ": PQCRequire} {
		got, err := ParsePQCMode(in)
		if err != nil || got != want {
			t.Errorf("ParsePQCMode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParsePQCMode("on"); err == nil {
		t.Error("an unknown mode must be rejected, not read as off")
	}
	if !PQCRequire.Stronger(PQCPrefer) || PQCOff.Stronger(PQCPrefer) {
		t.Error("Stronger ordering is wrong")
	}
}

func TestIsPQKex(t *testing.T) {
	for _, k := range []string{KexMLKEM768X25519, KexSNTRUP761X25519, KexSNTRUP761X25519OpenSSH} {
		if !IsPQKex(k) {
			t.Errorf("%s is a PQ hybrid", k)
		}
	}
	for _, k := range []string{"curve25519-sha256", "ecdh-sha2-nistp256", ""} {
		if IsPQKex(k) {
			t.Errorf("%q is not post-quantum", k)
		}
	}
}

func TestOpenVPNGroups(t *testing.T) {
	cases := []struct {
		fips bool
		mode PQCMode
		want string
		pq   bool
	}{
		{false, PQCOff, "secp256r1:secp384r1", false},
		{true, PQCOff, "secp256r1:secp384r1", false},
		{false, PQCPrefer, "X25519MLKEM768:SecP256r1MLKEM768:secp256r1:secp384r1", true},
		{false, PQCRequire, "X25519MLKEM768:SecP256r1MLKEM768", true},
		{true, PQCPrefer, "SecP256r1MLKEM768:SecP384r1MLKEM1024:secp256r1:secp384r1", true},
		{true, PQCRequire, "SecP256r1MLKEM768:SecP384r1MLKEM1024", true},
	}
	for _, c := range cases {
		got, pq := For(c.fips).OpenVPNGroups(c.mode)
		if got != c.want || pq != c.pq {
			t.Errorf("fips=%v %s: got %q pq=%v; want %q pq=%v", c.fips, c.mode, got, pq, c.want, c.pq)
		}
		if c.fips && strings.Contains(got, "X25519") {
			t.Errorf("FIPS groups must not use X25519: %q", got)
		}
	}
}
