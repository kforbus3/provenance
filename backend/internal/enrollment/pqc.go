package enrollment

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/controlplane"
	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/pqc"
	"github.com/kforbus3/provenance/backend/internal/secretbox"
)

// hostPSKPending is where enrollment leaves a host's WireGuard pre-shared key for
// hostWGScript to pick up (and delete) as it writes the tunnel config.
func (s *Service) hostPSKPending() string {
	return "/etc/wireguard/" + s.cfg.WGInterface + ".psk.pending"
}

// jumpPSKPending is the same for the jump host's peer entry.
func (s *Service) jumpPSKPending(hostname string) string {
	return "/etc/wireguard/peers/" + sanitize(hostname) + ".psk.pending"
}

// enrollmentPSK returns a fresh pre-shared key when the host's post-quantum policy
// asks for one, else "". A new key every enrollment: re-enrolling is how a host's
// overlay identity is renewed, and the key is part of it.
func (s *Service) enrollmentPSK(ctx context.Context, host *models.Host) (string, error) {
	if s.pqc == nil || s.pqc.EffectiveMode(ctx, host.ID) == cryptoprofile.PQCOff {
		return "", nil
	}
	return pqc.GeneratePSK()
}

// deliverPending puts secret at dest as root without it appearing on a command
// line: stdin to a 0600 temp file as the login user, then a privileged move.
func deliverPending(c *ssh.Client, priv func(string) (string, error), dest, secret string) error {
	unpriv, move := pqc.SecretDeliveryScripts(dest)
	out, err := runWithInput(c, unpriv, secret)
	if err != nil {
		return fmt.Errorf("stage the WireGuard pre-shared key: %v: %s", err, oneLine(out))
	}
	tmp := pqc.Marker(out, "PQC_TMP")
	if tmp == "" {
		return fmt.Errorf("stage the WireGuard pre-shared key: no temporary path")
	}
	if out, err := priv(move(tmp)); err != nil || !strings.Contains(out, "PQC_DELIVERED") {
		return fmt.Errorf("move the WireGuard pre-shared key into place: %v: %s", err, oneLine(out))
	}
	return nil
}

// recordEnrollmentPSK stores the key enrollment just set (sealed), or clears a
// stale one when the policy asked for none, so a standby jump host rebuilds the
// peer exactly as the live hub has it.
func (s *Service) recordEnrollmentPSK(ctx context.Context, host *models.Host, psk, deliveredOver string) {
	if s.pqc == nil {
		return
	}
	sealed := ""
	if psk != "" {
		var err error
		if sealed, err = secretbox.Seal(s.cfg.CAKeyPassphrase, []byte(psk)); err != nil {
			s.log.Error("seal enrollment WireGuard pre-shared key", "host", host.Hostname, "err", err)
			return
		}
	}
	if err := s.store.SetHostWGPSK(ctx, host.ID, sealed, deliveredOver); err != nil {
		s.log.Error("record enrollment WireGuard pre-shared key", "host", host.Hostname, "err", err)
	}
}

// applyPQCAtEnrollment brings the host's sshd to its post-quantum policy as the
// last enrollment step. Reported, never fatal.
func (s *Service) applyPQCAtEnrollment(ctx context.Context, host *models.Host, step func(name, status, detail string)) {
	if s.pqc == nil {
		return
	}
	mode := s.pqc.EffectiveMode(ctx, host.ID)
	if mode == cryptoprofile.PQCOff {
		return
	}
	fresh, err := s.store.GetHost(ctx, host.ID)
	if err != nil {
		step("configure_post_quantum", "warning", "could not reload the host: "+err.Error())
		return
	}
	if controlplane.Is(fresh, s.cfg) {
		step("configure_post_quantum", "skipped", "part of Provenance's control plane: apply the "+string(mode)+
			" policy from the host's page, where it asks for confirmation")
		return
	}
	if err := pqc.Eligible(fresh); err != nil {
		step("configure_post_quantum", "skipped", err.Error())
		return
	}
	res, err := s.pqc.Apply(ctx, fresh, pqc.ApplyOptions{KeepPolicy: true, SkipOverlay: true})
	if err != nil {
		step("configure_post_quantum", "warning", fmt.Sprintf("%s policy not applied to sshd: %v", mode, err))
		return
	}
	detail := fmt.Sprintf("%s: sshd key exchange %s", mode, orDefault(res.SSHDKex, "unchanged"))
	if res.SSHKex != "" {
		detail += "; a new connection negotiated " + res.SSHKex
	}
	status := "ok"
	if len(res.Warnings) > 0 {
		status = "warning"
		detail += " — " + strings.Join(res.Warnings, "; ")
	}
	step("configure_post_quantum", status, detail)
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// startPQCAfterScriptEnroll starts the full policy apply (sshd and overlay key) for
// a host enrolled through the no-install script, when its policy asks for one.
func (s *Service) startPQCAfterScriptEnroll(ctx context.Context, host *models.Host, step func(name, status, detail string)) {
	if s.pqc == nil {
		return
	}
	mode := s.pqc.EffectiveMode(ctx, host.ID)
	if mode == cryptoprofile.PQCOff {
		return
	}
	fresh, err := s.store.GetHost(ctx, host.ID)
	if err != nil {
		step("configure_post_quantum", "warning", "could not reload the host: "+err.Error())
		return
	}
	if controlplane.Is(fresh, s.cfg) {
		step("configure_post_quantum", "skipped", "part of Provenance's control plane: apply the "+string(mode)+
			" policy from the host's page, where it asks for confirmation")
		return
	}
	if err := s.pqc.Start(ctx, fresh, pqc.ApplyOptions{KeepPolicy: true}, func(res *pqc.ApplyResult, err error) {
		if err != nil {
			s.log.Warn("post-quantum policy after script enrollment", "host", fresh.Hostname, "err", err)
		}
	}); err != nil {
		step("configure_post_quantum", "warning", err.Error())
		return
	}
	step("configure_post_quantum", "ok", "applying the "+string(mode)+" policy (sshd and the overlay key) in the "+
		"background; its result is on the host's Post-quantum panel")
}
