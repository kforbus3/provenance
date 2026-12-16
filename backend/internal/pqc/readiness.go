package pqc

import (
	"context"
	"fmt"
	"strings"

	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/sshgw"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// HostReadiness is one host's line in the readiness report.
type HostReadiness struct {
	store.HostPQCRow
	// Effective is the policy that applies: the host's own, or Provenance's mode.
	Effective string `json:"effective"`
	// Eligible says whether the host's own sshd/overlay can be managed; Reason
	// says why not.
	Eligible bool   `json:"eligible"`
	Reason   string `json:"reason,omitempty"`
	// PostQuantum is what Provenance's last connection to it negotiated:
	// "yes", "no", or "unknown" (no connection recorded yet).
	PostQuantum string `json:"postQuantum"`
	// Capable says whether its OpenSSH implements ML-KEM: from a probe when there
	// has been one, else from the OpenSSH version the inventory refresh recorded.
	Capable string `json:"capable"`
	// RequireBlocks is true when switching Provenance to require would cut
	// Provenance off from this host.
	RequireBlocks bool     `json:"requireBlocks"`
	Notes         []string `json:"notes"`
}

// Readiness is the post-quantum picture of the deployment.
type Readiness struct {
	Mode    string               `json:"mode"`
	FIPS    bool                 `json:"fips"`
	JumpKEX sshgw.KEXObservation `json:"jumpKex"` // what the gateway's last jump connection negotiated
	Jump    JumpStatus           `json:"jump"`
	Hosts   []HostReadiness      `json:"hosts"`
	Counts  ReadinessCounts      `json:"counts"`
	Covered []string             `json:"covered"`
	Limits  []string             `json:"limits"`
}

// ReadinessCounts summarises the host list.
type ReadinessCounts struct {
	Hosts         int `json:"hosts"`
	PostQuantum   int `json:"postQuantum"`
	Classical     int `json:"classical"`
	Unknown       int `json:"unknown"`
	RequireBlocks int `json:"requireBlocks"`
	WGHosts       int `json:"wgHosts"`
	WGWithPSK     int `json:"wgWithPsk"`
}

// Readiness builds the report. Read-only: it never connects to anything (the
// monitor and applies keep the data current), so it is cheap to load.
func (s *Service) Readiness(ctx context.Context) (*Readiness, error) {
	rows, err := s.st.ListHostPQC(ctx)
	if err != nil {
		return nil, err
	}
	mode := s.Mode()
	r := &Readiness{
		Mode:    string(mode),
		FIPS:    s.cfg.FIPSMode,
		JumpKEX: s.gw.JumpKEX(),
		Jump:    s.JumpStatus(),
		Hosts:   make([]HostReadiness, 0, len(rows)),
		Covered: []string{
			"SSH from Provenance to every host and to the jump host (ML-KEM-768 + X25519, mlkem768x25519-sha256)",
			"Each host's sshd, per host: prefer keeps ML-KEM offered, require refuses classical key exchange",
			"WireGuard overlay: a per-host pre-shared key on both ends of the tunnel",
			"OpenVPN overlay: ML-KEM hybrid TLS groups (X25519MLKEM768; SecP256r1MLKEM768 under FIPS)",
			"Playbook runs (the runner's OpenSSH client follows the mode)",
		},
		Limits: []string{
			"Signatures stay classical (SSH certificates, host keys, X.509): OpenSSH has no ML-DSA keys yet, and a " +
				"signature cannot be forged after the fact, so recorded traffic does not depend on them",
			"Outbound TLS to integrations uses Go's default, which already offers X25519MLKEM768 first; it is not " +
				"forced, because those servers are not Provenance's to configure",
			"The browser to Provenance connection is TLS on whatever terminates it in front of Provenance",
		},
	}
	for _, row := range rows {
		h := HostReadiness{HostPQCRow: row, Notes: []string{}}
		h.Effective = string(mode)
		if row.Policy != "" {
			h.Effective = row.Policy
		}
		model := &models.Host{
			ID: row.HostID, Hostname: row.Hostname, Enrolled: row.Enrolled, Protocol: row.Protocol,
			AuthMethod: row.AuthMethod, Options: models.HostOptions{DeviceType: row.DeviceType},
			Inventory: &models.HostInventory{OSName: row.OSName},
		}
		if err := Eligible(model); err != nil {
			h.Reason = err.Error()
		} else {
			h.Eligible = true
		}

		switch {
		case row.SSHKex == "":
			h.PostQuantum = "unknown"
			r.Counts.Unknown++
		case cryptoprofile.IsPQKex(row.SSHKex):
			h.PostQuantum = "yes"
			r.Counts.PostQuantum++
		default:
			h.PostQuantum = "no"
			r.Counts.Classical++
		}
		switch {
		case row.MLKEMCapable != nil && *row.MLKEMCapable, h.PostQuantum == "yes":
			h.Capable = "yes"
		case row.MLKEMCapable != nil:
			h.Capable = "no"
		default:
			h.Capable = capableFromVersion(firstNonEmpty(row.OpenSSHVersion, row.SSHVersion))
		}

		// What require would do to it. RDP hosts are reached through the jump host
		// only, so their own SSH does not matter; everything Provenance opens an SSH
		// session to does.
		if row.Protocol != "rdp" && h.Capable != "yes" {
			h.RequireBlocks = true
			r.Counts.RequireBlocks++
			switch h.Capable {
			case "no":
				h.Notes = append(h.Notes, "OpenSSH without ML-KEM: require would make it unreachable")
			default:
				h.Notes = append(h.Notes, "capability unknown: require could make it unreachable")
			}
		}
		if h.PostQuantum == "no" && h.Capable == "yes" {
			h.Notes = append(h.Notes, "capable but the last session was classical: its sshd does not offer ML-KEM (apply prefer to fix)")
		}
		if row.WGAddress != "" && row.Overlay != "openvpn" {
			r.Counts.WGHosts++
			if row.HasWGPSK {
				r.Counts.WGWithPSK++
				if row.WGPSKKex != "" && !cryptoprofile.IsPQKex(row.WGPSKKex) {
					h.Notes = append(h.Notes, fmt.Sprintf("its WireGuard key was delivered over a classical session (%s)", row.WGPSKKex))
				}
			} else if h.Effective != string(cryptoprofile.PQCOff) {
				h.Notes = append(h.Notes, "no WireGuard pre-shared key yet: apply the policy to set one")
			}
		}
		if row.AppliedPolicy != "" && row.AppliedPolicy != h.Effective {
			h.Notes = append(h.Notes, fmt.Sprintf("applied %s, but %s now applies: apply again", row.AppliedPolicy, h.Effective))
		}
		r.Hosts = append(r.Hosts, h)
	}
	r.Counts.Hosts = len(r.Hosts)
	return r, nil
}

// capableFromVersion guesses ML-KEM support from an `ssh -V` string: OpenSSH 9.9
// added it. A guess, labelled as such by the caller; a probe replaces it.
func capableFromVersion(v string) string {
	i := strings.Index(v, "OpenSSH_")
	if i < 0 {
		return "unknown"
	}
	ver := v[i+len("OpenSSH_"):]
	var maj, min int
	if _, err := fmt.Sscanf(ver, "%d.%d", &maj, &min); err != nil {
		return "unknown"
	}
	if maj > 9 || (maj == 9 && min >= 9) {
		return "yes"
	}
	return "no"
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
