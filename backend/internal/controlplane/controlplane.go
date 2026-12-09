// Package controlplane answers one question: would acting on this host risk
// severing Provenance's access to the fleet?
//
// It lives in its own package because two very different operations need the same
// answer and must not disagree: hardening a host (scan remediation), and moving a
// host's login account. The account migration was written without it and swept the
// Provenance host itself, deleting the account its own operators connect with.
package controlplane

import (
	"strings"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/models"
)

// controlPlaneTags mark a host as part of Provenance's own control plane. Remediating
// such a host can sever Provenance's access to the entire fleet, so the UI/API
// require an extra confirmation before applying fixes to it.
// Tags that mark a host as control plane.
var controlPlaneTags = map[string]bool{"control-plane": true, "protected": true}

// Is reports whether remediating this host risks locking Provenance
// out of the fleet. It is true when the host:
//   - carries a "control-plane" or "protected" tag,
//   - is explicitly listed in PROV_CONTROL_PLANE_HOSTS, or
//   - matches the jump host's identity — remediating the SSH gateway breaks the
//     path to every managed host.
//
// It is intentionally a warning gate, not a hard block: an operator may still
// harden such a host deliberately, but not by accident.
func Is(host *models.Host, cfg *config.Config) bool {
	if host == nil || cfg == nil {
		return false
	}
	for _, t := range host.Tags {
		if controlPlaneTags[strings.ToLower(strings.TrimSpace(t))] {
			return true
		}
	}
	// Identity strings that name THIS host.
	ids := map[string]bool{}
	for _, v := range []string{host.Hostname, host.Address, host.WGAddress} {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			ids[v] = true
		}
	}
	// Operator-declared control-plane hosts.
	for _, h := range cfg.Live().ControlPlaneHosts {
		if ids[strings.ToLower(strings.TrimSpace(h))] {
			return true
		}
	}
	// The jump host (SSH gateway and overlay hub for BOTH transports): breaking it
	// breaks every host. It answers on one address per overlay, so both count.
	for _, jh := range []string{hostPart(cfg.JumpHost), cfg.WGJumpIP, cfg.OVPNJumpIP, hostPart(cfg.WGJumpEndpoint)} {
		if jh = strings.ToLower(strings.TrimSpace(jh)); jh != "" && ids[jh] {
			return true
		}
	}
	return false
}

// hostPart strips a trailing :port from a "host:port" string. A value with no
// port (a bare hostname or a portless IPv4) is returned unchanged.
func hostPart(hp string) string {
	hp = strings.TrimSpace(hp)
	i := strings.LastIndex(hp, ":")
	if i < 0 {
		return hp
	}
	port := hp[i+1:]
	if port == "" {
		return hp
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return hp // not a port (e.g. an IPv6 literal) — leave as-is
		}
	}
	return hp[:i]
}
