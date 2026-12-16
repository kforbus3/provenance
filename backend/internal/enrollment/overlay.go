package enrollment

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/overlay"
	"github.com/kforbus3/provenance/backend/internal/sshgw"
)

// enrollCertOverlay provisions a certificate-authenticated overlay (OpenVPN)
// for a host in place of WireGuard: it assigns the host a stable overlay
// address, brings up the VPN server on the jump host, and provisions the host onto the
// tunnel. The assigned address is returned and stored in the same wg_address column
// WireGuard uses, so the SSH gateway dials the host identically regardless of overlay.
// The specific overlay's mechanics live behind the overlay.Overlay interface; this
// method owns only the shared address assignment, endpoint resolution, and step log.
func (s *Service) enrollCertOverlay(
	ctx context.Context,
	ov overlay.Overlay,
	host *models.Host,
	jumpClient *ssh.Client,
	priv func(string) (string, error),
	params EnrollParams,
	step func(name, status, detail string),
) (overlayIP string, err error) {
	// Assign this host's address on the cert overlay's own pool. A host arriving from
	// WireGuard is renumbered here — the plans are deliberately different subnets.
	p := s.plan(ov.Name())
	overlayIP, err = s.assignOverlayAddress(ctx, host, p)
	if err != nil {
		return "", err
	}

	// jumpRun runs a privileged script on the jump host; hostRun (priv) runs one on the
	// managed host. The overlay provisioner supplies the scripts; we run them.
	jumpRun := func(script string) (string, error) {
		return run(jumpClient, "sudo sh -c "+shellQuote(script))
	}

	// 1) Bring up the VPN server on the jump host (idempotent).
	serverDetail, err := ov.EnsureServer(ctx, jumpRun)
	if err != nil {
		return "", fmt.Errorf("provision %s server: %w", ov.Name(), err)
	}
	step("configure_jump_server", "ok", serverDetail)

	// 2) Provision the host onto the tunnel (issue cert, pin address, bring up). The
	//    endpoint host follows the same precedence as WireGuard; the overlay applies its
	//    own port.
	endpoint := strings.TrimSpace(params.WGEndpoint)
	if endpoint == "" {
		endpoint = s.store.WireGuardEndpoint(ctx)
	}
	if endpoint == "" {
		endpoint = s.cfg.WGJumpEndpoint
	}
	detail, err := ov.ProvisionHost(ctx, host.ID, overlayIP, endpoint, priv, jumpRun)
	if err != nil {
		return "", err
	}
	step("configure_host_overlay", "ok", detail)
	// Which TLS groups the host's client ended up with, for the post-quantum report.
	if s.pqc != nil {
		state := "classical-groups"
		if strings.Contains(detail, "ML-KEM hybrid TLS groups") {
			state = "hybrid-groups"
		}
		if err := s.store.SetHostOverlayState(ctx, host.ID, state); err != nil {
			s.log.Warn("record overlay post-quantum state", "host", host.Hostname, "err", err)
		}
	}

	// 3) Prove the tunnel end to end, from the jump host to the overlay address. Both
	//    ends reporting healthy is not the same as a data plane: the host can hold a
	//    tun device while the jump host has no route to it. This is also the check the
	//    WireGuard teardown is gated on, and the reason it has to be specific to the
	//    overlay address — every other verification in enrollment falls back to the
	//    host's management address, so all of them pass over the LAN with no tunnel at
	//    all, which is exactly how a never-started overlay collected a row of green
	//    steps and then took its host offline.
	if err := s.verifyOverlayReachable(ctx, jumpClient, overlayIP, host.SSHPort); err != nil {
		return "", fmt.Errorf("%s tunnel is not carrying traffic: %w", ov.Name(), err)
	}
	step("verify_overlay_tunnel", "ok",
		fmt.Sprintf("jump host reached %s:%d over the %s tunnel", overlayIP, host.SSHPort, ov.Name()))

	return overlayIP, nil
}

// overlayVerifyWindow is how long the tunnel gets to start carrying traffic before the
// switch is called a failure. It is a property of OpenVPN's reconnect behaviour (it has
// to cover the server's pushed ping-restart), not a guess — so whatever context an
// enrollment runs under MUST allow at least this long, or the cap decides the outcome
// instead of the tunnel. enrollmentBudget is what guarantees that; TestEnrollmentBudget
// CoversOverlayVerify pins the relationship.
const overlayVerifyWindow = 90 * time.Second

// verifyOverlayReachable dials the host's overlay address FROM the jump host, which is
// the path every Provenance session takes. It is deliberately narrow: no management-address
// fallback, no hostname, nothing that can succeed while the overlay is dead.
//
// It retries to a deadline rather than deciding on one attempt, because a tunnel that
// is legitimately re-establishing looks exactly like a broken one for up to a minute.
// Restarting the jump host drops every client, and OpenVPN's `persist-tun` keeps the
// device and its address on the host across that — so the host-side check passes on a
// tunnel with no data plane, and this is the check that notices. A single attempt in
// that window failed enrollments whose overlay was seconds from working, and (because
// the teardown is gated here) left hosts sitting on both transports.
//
// The window covers the server's pushed ping-restart, which is what bounds a client's
// own reconnect.
func (s *Service) verifyOverlayReachable(ctx context.Context, jumpClient *ssh.Client, overlayIP string, port int) error {
	if port <= 0 {
		port = 22
	}
	deadline := time.Now().Add(overlayVerifyWindow)
	var lastErr error
	for {
		// Bounded per attempt: a black-holed overlay address does not refuse the
		// connection, it hangs, and DialContext through the jump host would otherwise
		// wait minutes.
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		conn, err := jumpClient.DialContext(dctx, "tcp", net.JoinHostPort(overlayIP, strconv.Itoa(port)))
		cancel()
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return fmt.Errorf(
		"no route from the jump host to %s:%d after %s (%v). The host holds the address but nothing "+
			"answers on it: the client may still be re-connecting (restarting the jump host drops every "+
			"tunnel, and the device keeps its address meanwhile), or the host's overlay firewall is "+
			"dropping the jump host — check peer isolation rules on its tunnel device",
		overlayIP, port, overlayVerifyWindow, lastErr)
}

// overlayPlan is one transport's address plan: the subnet its hosts are numbered
// from and the jump host's own address on it.
//
// The two overlays MUST have different plans on a deployment that runs both. They
// terminate on the same jump host and each puts its jump address on its own
// interface, so one shared subnet gives that host two connected routes for the same
// prefix — the kernel resolves that once, for the whole subnet, not per host, and
// every host behind the losing interface becomes unreachable. Separate plans are
// what make a per-host transport choice (and switching a host between transports)
// work at all.
type overlayPlan struct {
	Name   string
	Subnet string
	JumpIP string
}

// plan resolves the address plan for an overlay name. Anything that is not a
// certificate overlay is WireGuard, matching effectiveOverlay's normalization.
func (s *Service) plan(name string) overlayPlan {
	if overlay.IsCertOverlay(name) {
		return overlayPlan{Name: name, Subnet: s.cfg.OVPNSubnet, JumpIP: s.cfg.OVPNJumpIP}
	}
	return overlayPlan{Name: "wireguard", Subnet: s.cfg.WGSubnet, JumpIP: s.cfg.WGJumpIP}
}

// assignOverlayAddress resolves the address a host should hold on the overlay it is
// enrolling onto: the one it already has when that address belongs to this plan,
// otherwise the next free address in the plan's pool.
//
// The "belongs to this plan" test is what makes switching transports work. Each
// overlay numbers hosts from its own subnet, so a host moving between them cannot
// keep its address — and silently keeping it would hand the host an address that
// routes into the transport it just left. Reassignment is therefore the normal case
// on a switch, and callers must treat the returned address as possibly new.
func (s *Service) assignOverlayAddress(ctx context.Context, host *models.Host, p overlayPlan) (string, error) {
	cur := strings.TrimSpace(host.WGAddress)
	if cur != "" && isOverlayAddr(cur, p.JumpIP) {
		if inUse, _ := s.store.WGAddressInUse(ctx, cur, host.ID); inUse {
			return "", fmt.Errorf("overlay address %s is already assigned to another host", cur)
		}
		return cur, nil
	}
	// Allocate from the plan's actual subnet (not a hardcoded /24) and reserve
	// atomically: ReserveWGAddress picks and assigns under an advisory lock in one
	// transaction, so two concurrent enrollments (or replicas) can never hand out
	// the same overlay address.
	next, err := s.store.ReserveWGAddress(ctx, host.ID, p.JumpIP, p.Subnet)
	if err != nil {
		return "", fmt.Errorf("assign an address on the %s overlay (%s): %w", p.Name, p.Subnet, err)
	}
	return next, nil
}

// releaseOverlayAddress drops the SSH host-key pin held for an overlay address a host
// has just been renumbered off.
//
// The pin is keyed by address, so the stale one is inert while nothing dials it — but
// overlay addresses are recycled, and the next host to be assigned this one would
// inherit a pin for the previous host's key and be refused every connection. Only the
// released address is cleared; the host's management-address and hostname pins are
// still valid and re-opening trust-on-first-use for them would be a needless window.
// Callers pass the address the host is moving OFF and have already established that
// it differs from the new one — host.WGAddress still holds the old value at that
// point, so this must not second-guess them by comparing against it.
func (s *Service) releaseOverlayAddress(ctx context.Context, host *models.Host, oldIP string) {
	oldIP = strings.TrimSpace(oldIP)
	if oldIP == "" {
		return
	}
	ids := sshgw.HostKeyIDs(host.SSHPort, oldIP)
	if _, err := s.store.DeleteHostKeys(ctx, ids); err != nil {
		s.log.Warn("could not release host key pin for a renumbered overlay address",
			"host", host.Hostname, "address", oldIP, "err", err)
		return
	}
	if s.gw != nil {
		s.gw.ForgetHostKeys(ids...)
	}
}
