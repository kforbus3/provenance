package pqc

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
	"github.com/kforbus3/provenance/backend/internal/sshgw"
)

// JumpStatus is what the last reconcile of the jump host found and did.
type JumpStatus struct {
	CheckedAt   time.Time `json:"checkedAt"`
	Mode        string    `json:"mode"`       // the mode it was reconciled to
	OpenSSH     string    `json:"openssh"`    // ssh -V on the jump host
	OpenSSL     string    `json:"openssl"`    // openssl version on the jump host
	Capable     bool      `json:"capable"`    // its OpenSSH implements ML-KEM
	SSHDKex     string    `json:"sshdKex"`    // its sshd's effective list
	OVPNServer  string    `json:"ovpnServer"` // "", "classical-groups" or "hybrid-groups"
	Changed     bool      `json:"changed"`    // the reconcile changed something
	Error       string    `json:"error,omitempty"`
	Description string    `json:"description"` // one line for the UI
}

// JumpStatus returns the last reconcile result.
func (s *Service) JumpStatus() JumpStatus {
	s.jumpMu.Lock()
	defer s.jumpMu.Unlock()
	return s.jumpStatus
}

// ReconcileJump brings the jump host's own sshd (and OpenVPN server, if it runs
// one) to Provenance's mode.
//
// The jump host is Provenance's own machine, so it follows Provenance's mode rather
// than a host policy: require restricts its sshd to the post-quantum hybrids (the
// sessions operators ProxyJump through it need an OpenSSH client from 9.0 on), off
// takes Provenance's directive away. It is called when the mode changes, at start,
// and periodically: the jump host's sshd_config.d is not on a volume, so a
// recreated jump container comes back on its image's defaults and this puts the
// policy back.
func (s *Service) ReconcileJump(ctx context.Context) JumpStatus {
	mode := s.Mode()
	st := JumpStatus{CheckedAt: time.Now(), Mode: string(mode)}
	defer func() {
		s.jumpMu.Lock()
		s.jumpStatus = st
		s.jumpMu.Unlock()
	}()
	jump := s.jumpTarget()
	defer jump.drop()
	if _, err := jump.client(ctx); err != nil {
		st.Error = "cannot reach the jump host: " + err.Error()
		st.Description = st.Error
		return st
	}
	out, err := jump.run(ctx, ProbeScript(s.cfg.WGInterface)+"\n"+ovpnServerProbe)
	probe := ParseProbe(out)
	if err != nil || !probe.OK {
		st.Error = fmt.Sprintf("probe failed: %v %s", err, oneLine(out))
		st.Description = st.Error
		return st
	}
	st.OpenSSH, st.OpenSSL, st.Capable = probe.OpenSSH, probe.OpenSSL, probe.MLKEMCapable()
	st.SSHDKex = strings.Join(probe.SSHDKex, ",")
	ovpnGroups := Marker(out, "PQC_OVPN_SERVER_GROUPS")

	if !jumpSSHDMatches(mode, probe) {
		if mode == cryptoprofile.PQCRequire && !st.Capable {
			st.Error = fmt.Sprintf("the jump host runs %s, which has no ML-KEM; with require, no connection through it "+
				"can be made at all. Rebuild it from the current image (Debian 13, OpenSSH 10)", firstWord(st.OpenSSH))
		} else if err := s.reconcileJumpSSHD(ctx, jump, mode); err != nil {
			st.Error = err.Error()
		} else {
			st.Changed = true
			if out, err := jump.run(ctx, ProbeScript(s.cfg.WGInterface)); err == nil {
				st.SSHDKex = strings.Join(ParseProbe(out).SSHDKex, ",")
			}
		}
	}

	// The OpenVPN server's groups follow the mode too; EnsureServer re-renders the
	// config and restarts the server only when its contents changed.
	if ovpnGroups != "" && s.ovpn != nil {
		_, want := s.ovpn.TLSLines(mode)
		if ovpnGroups != want {
			if _, err := s.ovpn.EnsureServer(ctx, func(script string) (string, error) { return jump.run(ctx, script) }); err != nil {
				st.Error = strings.TrimSpace(st.Error + "; OpenVPN server: " + err.Error())
			} else {
				st.Changed = true
				ovpnGroups = want
			}
		}
		st.OVPNServer = groupState(ovpnGroups)
	}
	st.Description = describeJump(st)
	return st
}

const ovpnServerProbe = `if [ -f /etc/openvpn/prov/server.conf.active ]; then
  echo "PQC_OVPN_SERVER_GROUPS=$(sed -n 's/^tls-groups[[:space:]]*//p' /etc/openvpn/prov/server.conf.active | head -1)"
fi`

// jumpSSHDMatches reports whether the jump host's sshd already is what mode asks.
func jumpSSHDMatches(mode cryptoprofile.PQCMode, p Probe) bool {
	switch mode {
	case cryptoprofile.PQCRequire:
		return allPQ(p.SSHDKex)
	case cryptoprofile.PQCPrefer:
		if !p.MLKEMCapable() {
			return true // nothing prefer can do
		}
		// Offering ML-KEM is not enough if it is Provenance's own require directive
		// doing the offering: prefer must give the classical exchanges back.
		return p.SSHDOffersMLKEM() && !(p.Ours && allPQ(p.SSHDKex))
	default:
		// off: Provenance's directive must be gone. A host whose sshd is PQ-only for
		// some other reason is left alone; only the directive is ours.
		return !p.Ours
	}
}

func (s *Service) reconcileJumpSSHD(ctx context.Context, jump *target, mode cryptoprofile.PQCMode) error {
	token := newToken("jumpsshd")
	backup, change := SSHDChange(token, mode, s.Window)
	if err := jump.stage(ctx, backup, change, ""); err != nil {
		return err
	}
	st, err := jump.await(ctx, token, s.Window)
	if err != nil || st.State != StateApplied {
		jump.revertNow(ctx, token)
		return fmt.Errorf("jump host sshd did not take the change: %v %s", err, sshdWhy(st.ApplyLog))
	}
	// Proof from a new connection: every connection Provenance makes goes through
	// here, so a jump sshd that stopped accepting the gateway is the whole fleet.
	c, err := s.gw.DialJumpSystem(ctx)
	if err != nil {
		jump.revertNow(ctx, token)
		return fmt.Errorf("a new connection to the jump host failed after the change, which was undone: %w", err)
	}
	got := sshgw.ClientKEX(c)
	_ = c.Close()
	if mode != cryptoprofile.PQCOff && !cryptoprofile.IsPQKex(got) {
		jump.revertNow(ctx, token)
		return fmt.Errorf("a new connection to the jump host negotiated %s after the change, which was undone", got)
	}
	state, err := jump.commit(ctx, token)
	if err != nil || state != StateCommitted {
		return fmt.Errorf("jump host sshd change ended %q (%v)", state, err)
	}
	return nil
}

func describeJump(st JumpStatus) string {
	if st.Error != "" {
		return st.Error
	}
	parts := []string{firstWord(st.OpenSSH)}
	if st.Capable {
		parts = append(parts, "ML-KEM capable")
	} else {
		parts = append(parts, "no ML-KEM (upgrade the jump host image)")
	}
	if st.OVPNServer != "" {
		parts = append(parts, "OpenVPN server: "+st.OVPNServer)
	}
	return strings.Join(parts, "; ")
}

// RunJumpReconciler reconciles the jump host at start (after a short delay, so the
// jump host has come up) and then every interval, until ctx ends.
func (s *Service) RunJumpReconciler(ctx context.Context, interval time.Duration, isLeader func() bool) {
	t := time.NewTimer(45 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if isLeader != nil && !isLeader() {
			t.Reset(interval)
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		st := s.ReconcileJump(rctx)
		cancel()
		if st.Error != "" {
			s.log.Warn("post-quantum: jump host reconcile", "err", st.Error)
		} else if st.Changed {
			s.log.Info("post-quantum: jump host brought to mode", "mode", st.Mode, "sshd_kex", st.SSHDKex)
		}
		t.Reset(interval)
	}
}

// Kick schedules an immediate reconcile (the mode just changed).
func (s *Service) Kick() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		st := s.ReconcileJump(ctx)
		if st.Error != "" {
			s.log.Warn("post-quantum: jump host reconcile after a mode change", "err", st.Error)
		}
	}()
}

func allPQ(kex []string) bool {
	for _, k := range kex {
		if !cryptoprofile.IsPQKex(k) {
			return false
		}
	}
	return len(kex) > 0
}
