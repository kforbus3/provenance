package sshgw

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
)

// PQCMode is the post-quantum mode in force right now. It is a live setting, read
// at the moment of each dial, so changing it in Settings needs no restart.
func (g *Gateway) PQCMode() cryptoprofile.PQCMode {
	if g.cfg == nil {
		return cryptoprofile.PQCOff
	}
	return cryptoprofile.ModeOrOff(g.cfg.Live().PQCMode)
}

// KEXObservation is the key exchange one SSH connection actually negotiated.
type KEXObservation struct {
	KEX string    `json:"kex"`
	At  time.Time `json:"at"`
}

// PostQuantum reports whether the observed exchange was a post-quantum hybrid.
func (o KEXObservation) PostQuantum() bool { return cryptoprofile.IsPQKex(o.KEX) }

// kexLog remembers the key exchange of the most recent connection to each address
// and to the jump host. It is what the readiness report shows for "what is actually
// on the wire", which a config file cannot answer.
type kexLog struct {
	mu     sync.Mutex
	byAddr map[string]KEXObservation
	jump   KEXObservation
}

func (l *kexLog) record(addr, kex string, jump bool) {
	if kex == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	o := KEXObservation{KEX: kex, At: time.Now()}
	if jump {
		l.jump = o
		return
	}
	if l.byAddr == nil {
		l.byAddr = map[string]KEXObservation{}
	}
	// Bounded: one entry per address Provenance dials, which is bounded by the
	// fleet. A cap stops a pathological caller growing it without limit.
	if len(l.byAddr) > 10000 {
		l.byAddr = map[string]KEXObservation{}
	}
	l.byAddr[addr] = o
}

// JumpKEX is the key exchange the most recent jump-host connection negotiated.
func (g *Gateway) JumpKEX() KEXObservation {
	g.kex.mu.Lock()
	defer g.kex.mu.Unlock()
	return g.kex.jump
}

// ObservedKEX is the key exchange the most recent connection to addr negotiated.
func (g *Gateway) ObservedKEX(addr string) (KEXObservation, bool) {
	g.kex.mu.Lock()
	defer g.kex.mu.Unlock()
	o, ok := g.kex.byAddr[addr]
	return o, ok
}

// NegotiatedKEX returns the key exchange an established client connection agreed,
// or "" when the connection does not expose it.
func NegotiatedKEX(c ssh.Conn) string {
	if c == nil {
		return ""
	}
	if am, ok := c.(ssh.AlgorithmsConnMetadata); ok {
		return am.Algorithms().KeyExchange
	}
	return ""
}

// ClientKEX is NegotiatedKEX for a *ssh.Client.
func ClientKEX(c *ssh.Client) string {
	if c == nil {
		return ""
	}
	return NegotiatedKEX(c.Conn)
}

// handshake is ssh.NewClientConn for every connection the gateway makes. It asks
// for the host's pinned key type first, records the negotiated key exchange, and
// turns require mode's refusal into an error that says what to do about it.
func (g *Gateway) handshake(c net.Conn, addr string, cfg *ssh.ClientConfig) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	return g.handshakeAs(c, addr, cfg, false)
}

func (g *Gateway) handshakeAs(c net.Conn, addr string, cfg *ssh.ClientConfig, jump bool) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	cfg = g.preferPinnedHostKey(addr, cfg)
	ncc, chans, reqs, err := ssh.NewClientConn(c, addr, cfg)
	if err != nil {
		return nil, nil, nil, g.kexErr(addr, cfg, err, jump)
	}
	g.kex.record(addr, NegotiatedKEX(ncc), jump)
	return ncc, chans, reqs, nil
}

// kexErr explains a handshake that failed because Provenance would only speak a
// post-quantum key exchange and the other end offered none.
//
// x/crypto's own message ("no common algorithm for key exchange; we offered
// [mlkem768x25519-sha256], peer offered [...]") is accurate and useless to an
// operator looking at a host that went offline after a settings change. The cause
// and the remedy are known here, so they are said here. The original error stays
// wrapped, so errors.Is still reaches the network errors beneath it.
func (g *Gateway) kexErr(addr string, cfg *ssh.ClientConfig, err error, jump bool) error {
	if err == nil || !strings.Contains(err.Error(), "no common algorithm for key exchange") {
		return err
	}
	if cfg == nil || len(cfg.KeyExchanges) == 0 {
		return err
	}
	offeredOnlyPQ := true
	for _, k := range cfg.KeyExchanges {
		if !cryptoprofile.IsPQKex(k) {
			offeredOnlyPQ = false
		}
	}
	if !offeredOnlyPQ {
		return err
	}
	what := addr
	if jump {
		what = "the jump host (" + addr + ")"
	}
	return fmt.Errorf("%w: post-quantum key exchange is required (Settings > Infrastructure > Post-quantum "+
		"cryptography = Require) and %s does not offer %s. It needs OpenSSH 9.9 or newer (Debian 13 "+
		"ships 10.0); upgrade it, or set the mode to Prefer", err, what, cryptoprofile.KexMLKEM768X25519)
}

// dialJumpOnce is ssh.Dial for the jump host, through handshakeAs so the jump hop's
// key exchange is recorded like every other.
func (g *Gateway) dialJumpOnce(cfg *ssh.ClientConfig) (*ssh.Client, error) {
	conn, err := net.DialTimeout("tcp", g.cfg.JumpHost, cfg.Timeout)
	if err != nil {
		return nil, err
	}
	ncc, chans, reqs, err := g.handshakeAs(conn, g.cfg.JumpHost, cfg, true)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ssh.NewClient(ncc, chans, reqs), nil
}

// ProbeHostKEX opens a system-credential connection to a managed host through the
// jump host, offering the host ONLY the given key exchanges, and returns what was
// negotiated. Nothing is run; the connection is closed at once.
//
// It is how an apply proves what a host's sshd will now accept rather than what its
// config file says. A host set to require is only proved by both halves: a
// hybrid-only offer succeeding AND a classical-only offer being refused. The second
// half is the one a config check cannot give -- a drop-in that another file
// overrides parses, validates and enforces nothing.
func (g *Gateway) ProbeHostKEX(ctx context.Context, hostID uuid.UUID, host string, port int, user string, kex []string) (string, error) {
	if g.issuer == nil {
		return "", fmt.Errorf("gateway issuer unavailable")
	}
	signer, err := g.issuer.SystemSigner(ctx, g.issuer.SystemHostPrincipals(hostID), 10*time.Minute)
	if err != nil {
		return "", err
	}
	jumpClient, err := g.DialJumpWithSigner(ctx, signer)
	if err != nil {
		return "", err
	}
	defer jumpClient.Close()
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	tunnel, err := jumpClient.DialContext(ctx, "tcp", target)
	if err != nil {
		return "", fmt.Errorf("tunnel to %s via jump: %w", target, err)
	}
	cfg := g.pin(&ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: g.hostKeyCallback(),
		Timeout:         15 * time.Second,
	})
	cfg.KeyExchanges = kex
	// Not g.handshake: a deliberately classical probe must not overwrite what the
	// readiness report shows for this host's real sessions.
	ncc, chans, reqs, err := ssh.NewClientConn(tunnel, target, g.preferPinnedHostKey(target, cfg))
	if err != nil {
		_ = tunnel.Close()
		return "", err
	}
	c := ssh.NewClient(ncc, chans, reqs)
	defer c.Close()
	return NegotiatedKEX(ncc), nil
}
