package enrollment

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/kforbus3/provenance/backend/internal/krl"
	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/overlay"
)

// EnrollScript generates a self-contained bootstrap script for the no-install
// flow. The operator sends it over their OWN ssh, then runs it on a second
// connection that has a TTY so sudo can prompt:
//
//	curl -H 'Authorization: Bearer <token>' \
//	  https://fleet/api/v1/hosts/<id>/enroll/script \
//	  | ssh user@host 'cat > ~/prov-enroll.sh' \
//	  && ssh -t user@host 'sudo sh ~/prov-enroll.sh; rm -f ~/prov-enroll.sh'
//
// Piping straight into `ssh user@host sudo sh` occupies stdin with the script
// and allocates no terminal, so sudo can't read a password ("a terminal is
// required") on any host without NOPASSWD.
//
// The script installs the Provenance CA trust and joins the host to the overlay the host
// is enrolling onto: WireGuard (the host generates a keypair and prints its public
// key, which the operator pastes back into the UI) or a certificate overlay such as
// OpenVPN (the client certificate is issued here and embedded in the script, so there
// is nothing to paste back). Either way FinishScriptEnroll completes it. No Provenance
// binary, password, or private key ever reaches the backend — the operator's existing
// ssh handles host authentication.
//
// overlayOverride is the operator's per-host VPN choice from the enrollment dialog
// (""/"wireguard"/"openvpn"); it follows the same precedence as the over-SSH flow.
func (s *Service) EnrollScript(ctx context.Context, sessionID uuid.UUID, host *models.Host, actor *uuid.UUID, wgEndpointOverride, overlayOverride string) (string, error) {
	loginUser := host.SSHUser
	if loginUser == "" {
		loginUser = "prov"
	}
	effOverlay := s.effectiveOverlay(EnrollParams{Overlay: overlayOverride}, host)

	jumpAddr, jumpPort := splitHostPort(s.cfg.JumpHost, 22)
	jumpClient, err := s.gw.DialDirect(ctx, sessionID.String(), jumpAddr, jumpPort, s.cfg.JumpUser)
	if err != nil {
		return "", fmt.Errorf("connect jump host: %w", err)
	}
	defer jumpClient.Close()

	// Assign + persist the overlay address so this and the finish step agree, and
	// re-generating the script is idempotent. On a switch this renumbers the host onto
	// the new overlay's pool, so the pin held for its old address has to go with it —
	// the gateway would otherwise refuse the first connection to the new address only
	// after the operator had already run the script.
	oldIP := strings.TrimSpace(host.WGAddress)
	wgIP, err := s.assignOverlayAddress(ctx, host, s.plan(effOverlay))
	if err != nil {
		return "", err
	}
	if oldIP != wgIP {
		s.releaseOverlayAddress(ctx, host, oldIP)
	}
	_ = s.store.SetHostWGAddress(ctx, host.ID, wgIP)

	caKeys, kerr := s.store.ListActiveCAPublicKeys(ctx, "user")
	if kerr != nil || len(caKeys) == 0 {
		return "", orErr(kerr, "no active user CA")
	}

	jumpEndpoint := strings.TrimSpace(wgEndpointOverride)
	if jumpEndpoint == "" {
		jumpEndpoint = s.store.WireGuardEndpoint(ctx)
	}
	if jumpEndpoint == "" {
		jumpEndpoint = s.cfg.WGJumpEndpoint
	}

	krlB64 := ""
	if krl.Available() {
		serials, _ := s.store.RevokedSerials(ctx)
		if b, e := krl.Build(caKeys, serials); e == nil {
			krlB64 = base64.StdEncoding.EncodeToString(b)
		}
	}

	// Record the transport BEFORE handing the script over: the finish step reads it
	// back to decide what it is completing, and the operator may run the script minutes
	// later from their own terminal, with no other channel to carry the choice.
	_ = s.store.SetHostOverlay(ctx, host.ID, effOverlay)

	_, _ = s.store.AppendAudit(ctx, models.AuditEvent{
		ActorID: actor, Action: "host.enroll_script", TargetKind: "host", TargetID: host.ID.String(),
		Detail: map[string]any{"wgAddress": wgIP, "method": "pipe", "overlay": effOverlay},
	})

	if overlay.IsCertOverlay(effOverlay) {
		return s.certOverlayScript(ctx, effOverlay, host, jumpClient,
			loginUser, strings.Join(caKeys, "\n"), wgIP, jumpEndpoint, krlB64)
	}

	// WireGuard: the managed host peers to the jump host's public key.
	jumpPub, err := run(jumpClient, "sudo cat /etc/wireguard/publickey 2>/dev/null || cat /etc/wireguard/publickey")
	if err != nil || strings.TrimSpace(jumpPub) == "" {
		return "", orErr(err, "jump host has no WireGuard public key")
	}
	return s.bootstrapScript(loginUser, strings.Join(caKeys, "\n"), wgIP,
		strings.TrimSpace(jumpPub), jumpEndpoint, krlB64, host.ID), nil
}

// certOverlayScript builds the no-install bootstrap script for a certificate overlay.
// The jump-side work — starting the VPN server, pinning this host's address to its
// certificate identity, and retiring any WireGuard peer it is moving off — happens
// here, over Provenance's own connection to the jump host. Only the host half travels in
// the script, so the client certificate and key are issued now and embedded in it.
//
// That embedding is why the script is a credential: it carries the host's overlay
// private key. It is fetched over an authenticated HTTPS request and piped straight to
// the host, and the bootstrap command deletes it after the run.
func (s *Service) certOverlayScript(
	ctx context.Context, name string, host *models.Host, jumpClient *ssh.Client,
	loginUser, caKeys, overlayIP, jumpEndpoint, krlB64 string,
) (string, error) {
	ov := s.overlays[name]
	if ov == nil {
		return "", fmt.Errorf("overlay %q is not available on this deployment", name)
	}
	jumpRun := func(script string) (string, error) {
		return run(jumpClient, "sudo sh -c "+shellQuote(script))
	}
	if _, err := ov.EnsureServer(ctx, jumpRun); err != nil {
		return "", fmt.Errorf("provision %s server: %w", ov.Name(), err)
	}
	hb, err := ov.PrepareHost(ctx, host.ID, overlayIP, jumpEndpoint, jumpRun)
	if err != nil {
		return "", err
	}
	// The host half of retiring a WireGuard tunnel is a phase of the script below —
	// this is the one flow where Provenance can't run it itself. The hub half waits for the
	// finish step: the operator may not run this script for a while, and pulling the
	// jump host's peer now would take a still-working host offline until they did.
	//
	// Whether there is anything to retire is judged on overlay state, NOT the recorded
	// overlay: generating this script already stamped the host as openvpn, so a second
	// generation would see a switch that has not happened yet and skip the teardown.
	// The teardown is a no-op on a host with no WireGuard, so erring toward running it
	// costs nothing.
	return s.certBootstrapScript(loginUser, caKeys, overlayIP, krlB64, host.ID, ov.Name(),
		hb, hasOverlayState(host)), nil
}

// EnrollScriptWindows generates a PowerShell script that joins a Windows host to the
// WireGuard overlay by dialing OUT to the jump host, so a remote Windows/RDP host is
// reachable through the jump host from anywhere — the same overlay model as Linux, but
// with no SSH/CA trust (Windows is reached over RDP/WinRM, not SSH). The operator runs
// it elevated on the host and pastes the reported public key back into Provenance
// (FinishScriptEnroll).
func (s *Service) EnrollScriptWindows(ctx context.Context, sessionID uuid.UUID, host *models.Host, actor *uuid.UUID, wgEndpointOverride string) (string, error) {
	jumpAddr, jumpPort := splitHostPort(s.cfg.JumpHost, 22)
	jumpClient, err := s.gw.DialDirect(ctx, sessionID.String(), jumpAddr, jumpPort, s.cfg.JumpUser)
	if err != nil {
		return "", fmt.Errorf("connect jump host: %w", err)
	}
	defer jumpClient.Close()
	jumpPub, err := run(jumpClient, "sudo cat /etc/wireguard/publickey 2>/dev/null || cat /etc/wireguard/publickey")
	if err != nil || strings.TrimSpace(jumpPub) == "" {
		return "", orErr(err, "jump host has no WireGuard public key")
	}
	jumpPub = strings.TrimSpace(jumpPub)

	// Assign + persist the overlay address so this and the finish step agree. Windows
	// hosts are WireGuard-only (the PowerShell script has no OpenVPN equivalent), so
	// this always draws from WireGuard's pool.
	wgIP, err := s.assignOverlayAddress(ctx, host, s.plan("wireguard"))
	if err != nil {
		return "", err
	}
	_ = s.store.SetHostWGAddress(ctx, host.ID, wgIP)

	jumpEndpoint := strings.TrimSpace(wgEndpointOverride)
	if jumpEndpoint == "" {
		jumpEndpoint = s.store.WireGuardEndpoint(ctx)
	}
	if jumpEndpoint == "" {
		jumpEndpoint = s.cfg.WGJumpEndpoint
	}

	_, _ = s.store.AppendAudit(ctx, models.AuditEvent{
		ActorID: actor, Action: "host.enroll_script", TargetKind: "host", TargetID: host.ID.String(),
		Detail: map[string]any{"wgAddress": wgIP, "method": "windows"},
	})

	return windowsWGScript(wgIP, jumpPub, jumpEndpoint, s.hostAllowedIPs(), s.cfg.WGPort), nil
}

// windowsWGScript builds the PowerShell that installs WireGuard for Windows, generates
// a keypair, writes a dial-out tunnel config, installs it as a persistent tunnel
// service, and prints the public key for the operator to hand back to Provenance.
//
// allowed is the peer's AllowedIPs — the jump host alone under peer isolation, the
// whole overlay subnet without it. See Service.hostAllowedIPs.
func windowsWGScript(wgIP, jumpPub, jumpEndpoint, allowed string, listenPort int) string {
	return strings.NewReplacer(
		"__WGIP__", wgIP,
		"__JUMPPUB__", jumpPub,
		"__ENDPOINT__", jumpEndpoint,
		"__ALLOWEDIPS__", allowed,
		"__LISTENPORT__", strconv.Itoa(listenPort),
	).Replace(windowsWGTemplate)
}

const windowsWGTemplate = `#Requires -RunAsAdministrator
# Provenance — Windows WireGuard enrollment. Run in an elevated PowerShell.
$ErrorActionPreference = "Stop"
$wgDir = "$env:ProgramFiles\WireGuard"

# 1. Install WireGuard for Windows if it isn't already present.
if (-not (Test-Path "$wgDir\wireguard.exe")) {
  Write-Host "Installing WireGuard for Windows..."
  try {
    winget install --id WireGuard.WireGuard -e --silent --accept-source-agreements --accept-package-agreements | Out-Null
  } catch {
    throw "WireGuard is not installed and automatic install failed. Install it from https://www.wireguard.com/install/ and re-run this script."
  }
}
$wg      = "$wgDir\wg.exe"
$wgquick = "$wgDir\wireguard.exe"

# 2. Generate a fresh WireGuard keypair.
#
# wg.exe reads the private key from STDIN and rejects anything after it -- including a
# carriage return. PowerShell's native-command pipeline terminates what it writes with
# CRLF, so the obvious
#
#   $pub = ($priv | & $wg pubkey).Trim()
#
# fails with "wg.exe: Trailing characters found after key", and enrollment stops before
# it has written anything at all. Measured on Windows Server 2025 with PowerShell 5.1:
# piping fails every time, a file holding the bare key succeeds every time.
#
# So the key goes through a file with no trailing CR, locked to SYSTEM+Administrators
# and deleted immediately. It is the same secret that is about to be written into the
# tunnel config a few lines below, and it exists for the length of one command.
$priv = (& $wg genkey).Trim()
$keyFile = Join-Path $env:TEMP ("prov-wgkey-" + [guid]::NewGuid().ToString("N"))
try {
  [IO.File]::WriteAllText($keyFile, $priv, (New-Object Text.ASCIIEncoding))
  icacls $keyFile /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
  $pub = (cmd.exe /c ('"' + $wg + '" pubkey < "' + $keyFile + '"')).Trim()
} finally {
  Remove-Item -LiteralPath $keyFile -Force -ErrorAction SilentlyContinue
}
if (-not $pub) { throw "could not derive the WireGuard public key from wg.exe" }

# 3. Write the tunnel config. A fixed ListenPort lets the jump host reach this
#    host directly (e.g. on a shared LAN) exactly as it does a Linux host, so the
#    tunnel comes up even when the configured Endpoint isn't reachable from here
#    (a LAN host can't hairpin to its own public address). When the host is remote,
#    the outbound keepalive to Endpoint still establishes the tunnel.
#    AllowedIPs is the jump host alone when overlay peer isolation is on, so this
#    host neither addresses nor accepts traffic from another managed host.
$conf = @"
[Interface]
PrivateKey = $priv
Address = __WGIP__/32
ListenPort = __LISTENPORT__

[Peer]
PublicKey = __JUMPPUB__
Endpoint = __ENDPOINT__
AllowedIPs = __ALLOWEDIPS__
PersistentKeepalive = 25
"@
# WireGuard for Windows' tunnel service reads this config file from its path on EVERY
# start (it is not copied into a store), so it must live at a PERSISTENT location — a
# %TEMP% file that gets cleaned up leaves the service unable to load its config after a
# reboot (it crash-loops with "Unable to load configuration from path"). Store it under
# ProgramData and lock the ACL to SYSTEM + Administrators, since it holds the private key.
$confDir = Join-Path $env:ProgramData "Provenance"
New-Item -ItemType Directory -Path $confDir -Force | Out-Null
$confPath = Join-Path $confDir "prov.conf"
Set-Content -Path $confPath -Value $conf -Encoding ascii
# S-1-5-18 = SYSTEM (the tunnel service account), S-1-5-32-544 = Administrators. SIDs are
# locale-independent (the account names differ on non-English Windows).
icacls $confPath /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null

# 4. Install + start the tunnel as a service (auto-connects on boot). Do NOT delete the
# config: the service reloads it from this path on every start, including after a reboot.
try { & $wgquick /uninstalltunnelservice fleet 2>$null | Out-Null } catch {}
& $wgquick /installtunnelservice $confPath
Start-Sleep -Seconds 2

# 5. Enable Remote Desktop and open the RDP port in Windows Firewall so Provenance can
#    broker sessions over the overlay (traffic arrives on the WireGuard interface from
#    the jump host). Best-effort; enrollment still succeeds if a step fails.
try {
  Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 0 -ErrorAction SilentlyContinue
  Enable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
  Write-Host "Remote Desktop enabled and firewall opened (TCP 3389)."
} catch {
  Write-Host "WARN: could not enable Remote Desktop: $($_.Exception.Message)"
}

# 6. Enable WinRM over HTTPS so Provenance can collect host facts (OS, CPU, memory, uptime)
#    securely. TLS on the 5986 listener means no plaintext and no AllowUnencrypted; the
#    traffic also stays inside the WireGuard tunnel. Best-effort: enrollment still
#    succeeds if this fails (facts just won't populate until WinRM is configured).
try {
  Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
  Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | Where-Object { $_.Keys -contains "Transport=HTTPS" } | ForEach-Object { Remove-Item -Path ("WSMan:\localhost\Listener\" + $_.Name) -Recurse -Force -ErrorAction SilentlyContinue }
  $winrmCert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation "Cert:\LocalMachine\My" -NotAfter (Get-Date).AddYears(10)
  New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $winrmCert.Thumbprint -Force | Out-Null
  New-NetFirewallRule -DisplayName "Provenance WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow -Profile Any -ErrorAction SilentlyContinue | Out-Null
  Write-Host "WinRM HTTPS (5986) configured for Provenance fact collection."
} catch {
  Write-Host "WARN: could not configure WinRM HTTPS listener: $($_.Exception.Message)"
}

# 7. Print the public key to paste back into Provenance.
Write-Host ""
Write-Host "================ Provenance enrollment ================"
Write-Host "Configured on this host:"
Write-Host "  - WireGuard tunnel 'fleet' (UDP __LISTENPORT__, managed by WireGuard)"
Write-Host "  - Remote Desktop + firewall (TCP 3389)"
Write-Host "  - WinRM HTTPS listener + firewall (TCP 5986)"
Write-Host "All Provenance traffic reaches this host over the WireGuard interface."
Write-Host ""
Write-Host "Paste this WireGuard PUBLIC KEY back into Provenance:"
Write-Host $pub
Write-Host "=================================================="
`

// FinishScriptEnroll completes the no-install flow after the operator has run
// the bootstrap script. Under WireGuard that means adding the host — identified by the
// public key the operator pasted — as a peer on the jump host; under a certificate
// overlay the hub side was already provisioned when the script was generated (the host
// is pinned to its certificate identity), so there is no key and nothing to add. Both
// then verify certificate login end to end.
func (s *Service) FinishScriptEnroll(ctx context.Context, sessionID uuid.UUID, host *models.Host, actor *uuid.UUID, hostPub string) (*Result, error) {
	certOverlay := overlay.IsCertOverlay(strings.TrimSpace(host.Overlay))
	hostPub = strings.TrimSpace(hostPub)
	if hostPub == "" && !certOverlay {
		return nil, fmt.Errorf("host public key is required (copy it from the bootstrap script output)")
	}
	if certOverlay {
		// Nothing identifies the host here but the certificate it holds; a pasted key
		// would be meaningless and storing it would resurrect the retired WireGuard peer
		// on a jump-host failover.
		hostPub = ""
	}
	wgIP := strings.TrimSpace(host.WGAddress)
	if wgIP == "" {
		return nil, fmt.Errorf("no overlay address assigned — generate and run the bootstrap script first")
	}
	mgmtAddr := host.Address
	if mgmtAddr == "" {
		mgmtAddr = host.Hostname
	}
	loginUser := host.SSHUser
	if loginUser == "" {
		loginUser = "prov"
	}

	job, err := s.store.CreateEnrollmentJob(ctx, host.ID, fmt.Sprintf("%s:%d", mgmtAddr, host.SSHPort), "", actor)
	if err != nil {
		return nil, err
	}
	step := func(name, status, detail string) {
		_ = s.store.AppendEnrollmentStep(ctx, job.ID, models.EnrollmentStep{
			Name: name, Status: status, Detail: detail, Timestamp: time.Now(),
		})
	}
	fail := func(name string, err error) (*Result, error) {
		step(name, "failed", err.Error())
		_ = s.store.FinishEnrollmentJob(ctx, job.ID, "failed", err.Error())
		return nil, fmt.Errorf("%s: %w", name, err)
	}

	jumpAddr, jumpPort := splitHostPort(s.cfg.JumpHost, 22)
	jumpClient, err := s.gw.DialDirect(ctx, sessionID.String(), jumpAddr, jumpPort, s.cfg.JumpUser)
	if err != nil {
		return fail("connect_jump_host", err)
	}
	defer jumpClient.Close()
	step("connect_jump_host", "ok", "jump host reachable")

	// The operator has just run the bootstrap script on the host over their own
	// ssh, which is the out-of-band proof of access this trust decision rests on.
	// If the host was rebuilt, its SSH host key changed and the pin from before the
	// rebuild would refuse the verification dial below (and every later connection),
	// leaving a host that enrolls "successfully" and can never be reached.
	if n := s.clearStalePins(ctx, host); n > 0 {
		step("clear_host_key_pin", "ok",
			fmt.Sprintf("dropped %d stale SSH host-key pin(s) — the host re-pins on the next connection", n))
	}

	// The jump keeps a static endpoint (mgmtAddr:WGPort) so it can dial the host
	// directly — for a host that shares the jump's LAN this brings the tunnel up
	// even when the host's own configured Endpoint isn't reachable from where the
	// host sits (a LAN host can't hairpin to its own public address). Windows hosts
	// enroll with a matching fixed ListenPort so this works for them exactly as it
	// does for Linux; when the host is remote, its outbound keepalive establishes
	// the tunnel and WireGuard relearns the real endpoint from that handshake.
	if certOverlay {
		step("configure_jump_peer", "skipped", fmt.Sprintf(
			"%s pins %s to this host's certificate — the jump host was configured when the script was generated",
			strings.TrimSpace(host.Overlay), wgIP))
		// Prove the tunnel before touching WireGuard. The operator says the script ran;
		// this is Provenance checking, over the overlay address specifically, that it worked.
		if verr := s.verifyOverlayReachable(ctx, jumpClient, wgIP, host.SSHPort); verr != nil {
			return fail("verify_overlay_tunnel", fmt.Errorf(
				"%s tunnel is not carrying traffic: %w — the host keeps its existing transport; "+
					"check the openvpn server on the jump host and the client on the host",
				strings.TrimSpace(host.Overlay), verr))
		}
		step("verify_overlay_tunnel", "ok", fmt.Sprintf(
			"jump host reached %s:%d over the %s tunnel", wgIP, host.SSHPort, strings.TrimSpace(host.Overlay)))

		// Only now give up the WireGuard claim on the same address: any peer the hub
		// still holds for this host, and the stored key a standby jump host would
		// rebuild it from. Idempotent — a host that was never on WireGuard reports
		// nothing to remove.
		var notes []string
		degraded := false
		s.retireJumpPeer(ctx, host, jumpClient, &notes, &degraded)
		if len(notes) > 0 {
			status := "ok"
			if degraded {
				status = "warning"
			}
			step("retire_wireguard", status, strings.Join(notes, "; "))
		}
	} else {
		hostEndpoint := fmt.Sprintf("%s:%d", mgmtAddr, s.cfg.WGPort)
		if verr := validatePeerInputs(hostPub, hostEndpoint, wgIP); verr != nil {
			return fail("configure_jump_peer", verr)
		}
		jumpScript := s.jumpPeerScript(host.Hostname, hostPub, hostEndpoint, wgIP)
		if jout, jerr := run(jumpClient, "sudo sh -c "+shellQuote(jumpScript)); jerr != nil {
			return fail("configure_jump_peer", orErr(jerr, jout))
		}
		step("configure_jump_peer", "ok", fmt.Sprintf("peer %s allowed-ips %s/32", short(hostPub), wgIP))

		// Persist the overlay public key so a standby jump host can rebuild peers on
		// failover (best-effort).
		if perr := s.store.SetHostWGPublicKey(ctx, host.ID, hostPub); perr != nil {
			s.log.Warn("persist host wg public key", "host", host.Hostname, "err", perr)
		}
	}
	_ = s.store.SetHostEnrolled(ctx, host.ID, true)
	// Same as the other enrollment path: record the account actually created, or
	// the monitor logs in as nobody and the host reads offline forever.
	_ = s.store.SetHostSSHUser(ctx, host.ID, loginUser)

	if host.Protocol == "rdp" {
		// Windows hosts have no SSH cert login; verify the RDP port is reachable over
		// the freshly-established overlay tunnel instead.
		port := host.RDPPort
		if port <= 0 {
			port = 3389
		}
		// Bound the check: the tunnel may still be settling (or the host firewall may
		// block 3389 over the WG interface), and DialContext through the jump host would
		// otherwise hang for minutes. A skip here doesn't fail enrollment.
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		conn, verr := jumpClient.DialContext(dctx, "tcp", net.JoinHostPort(wgIP, strconv.Itoa(port)))
		cancel()
		if verr == nil {
			_ = conn.Close()
			step("verify_rdp_overlay", "ok", fmt.Sprintf("rdp reachable at %s:%d over the overlay", wgIP, port))
		} else {
			step("verify_rdp_overlay", "skipped", verr.Error())
		}
	} else if id, verr := s.validateCertLogin(ctx, host.ID, wgIP, mgmtAddr, host.SSHPort, loginUser); verr == nil {
		step("verify_certificate_login", "ok", "cert login via jump host: "+oneLine(id))
	} else {
		// An enrollment nobody can log in through is not a success. This used to be
		// recorded as "skipped" while the job still finished "succeeded", so a host
		// that was provisioned but unreachable looked identical to a working one —
		// and the operator only found out when the host sat offline. The host stays
		// marked enrolled (the provisioning really did happen) and re-running is
		// idempotent, so a false negative costs one more run.
		return fail("verify_certificate_login", verr)
	}

	// Post-quantum. The bootstrap script cannot carry the overlay key -- it passes
	// through the operator's browser and terminal -- so this flow enrolls without
	// one and then applies the host's whole policy (sshd and key) the way the host
	// page does, now that Provenance can log in to it itself. In the background: it
	// re-keys the tunnel and proves it from a new connection, which takes longer
	// than this request should wait.
	s.startPQCAfterScriptEnroll(ctx, host, step)

	_ = s.store.FinishEnrollmentJob(ctx, job.ID, "succeeded", "")
	_, _ = s.store.AppendAudit(ctx, models.AuditEvent{
		ActorID: actor, Action: "host.enroll", TargetKind: "host", TargetID: host.ID.String(),
		Detail: map[string]any{"wgAddress": wgIP, "hostPublicKey": hostPub, "method": "pipe",
			"overlay": strings.TrimSpace(host.Overlay), "jobId": job.ID},
	})
	final, _ := s.store.GetEnrollmentJob(ctx, job.ID)
	return &Result{Job: final, WGAddr: wgIP, HostPub: hostPub}, nil
}

// phase renders one step of a bootstrap script: a labelled subshell (so its `set -e`
// is scoped to the step), whose output is held back unless the step fails or fails to
// print marker — a step that exits 0 without doing its job is still a failure.
func phase(num, label, body, marker, failMsg string) string {
	check := ""
	if marker != "" {
		check = fmt.Sprintf("grep -q %s \"$F\" || { sed 's/^/  /' \"$F\"; echo '[prov] FAILED: %s'; exit 1; }\n", marker, failMsg)
	}
	return fmt.Sprintf(`echo '[prov] %s %s'
F=$(mktemp)
(
%s
) >"$F" 2>&1 || { sed 's/^/  /' "$F"; echo '[prov] FAILED: %s'; exit 1; }
%s`, num, label, body, failMsg, check)
}

// bootstrapScript assembles the host-side script from the same building blocks
// the over-SSH enrollment uses. Each phase runs in a subshell (so its `set -e`
// is scoped) and is checked for its success marker; the host's WireGuard public
// key is surfaced at the end for the operator to paste back.
func (s *Service) bootstrapScript(loginUser, caKeys, wgIP, jumpPub, jumpEndpoint, krlB64 string, hostID uuid.UUID) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# Provenance — host bootstrap (no-install enrollment).\n")
	b.WriteString("# Run as root, e.g.:  ssh -t USER@HOST 'sudo sh ~/prov-enroll.sh'\n")
	b.WriteString("set -e\n")
	b.WriteString(`if [ "$(id -u)" != 0 ]; then echo '[prov] must run as root (run: ssh -t USER@HOST "sudo sh ~/prov-enroll.sh")'; exit 1; fi` + "\n\n")

	b.WriteString(phase("1/4", "installing SSH certificate trust",
		s.caTrustScript(loginUser, caKeys, hostID), "CA_OK", "CA trust") + "\n")
	b.WriteString(phase("2/4", "installing WireGuard tooling",
		wgInstallScript, "WG_INSTALLED", "WireGuard install") + "\n")

	// Phase 3 captures the interface output to extract the host public key.
	b.WriteString(fmt.Sprintf(`echo '[prov] 3/4 configuring WireGuard interface'
IFOUT=$(mktemp)
(
%s
) >"$IFOUT" 2>&1 || { sed 's/^/  /' "$IFOUT"; echo '[prov] FAILED: WireGuard interface'; exit 1; }
HOSTPUB=$(sed -n 's/^HOSTPUB=//p' "$IFOUT")
WGADDR=$(sed -n 's/^WGADDR=//p' "$IFOUT")
[ -n "$HOSTPUB" ] || { sed 's/^/  /' "$IFOUT"; echo '[prov] FAILED: no host public key produced'; exit 1; }
`, s.hostWGScript(wgIP, jumpPub, jumpEndpoint)))

	if krlB64 != "" {
		b.WriteString(fmt.Sprintf(`echo '[prov] 4/4 enabling certificate revocation'
(
%s
) >/dev/null 2>&1 && echo '[prov] revocation enforced' || echo '[prov] WARN: revocation not enforced (continuing)'
`, s.krlInstallScript(krlB64)))
	}

	b.WriteString(`
echo ''
echo '==================== PROVENANCE ===================='
echo "Bootstrap complete. Overlay address: $WGADDR"
echo ''
echo 'Paste this HOST PUBLIC KEY into the Finish step in the UI:'
echo ''
echo "    $HOSTPUB"
echo ''
echo '======================================================='
`)
	return b.String()
}

// certBootstrapScript is bootstrapScript for a certificate overlay. The shape is the
// same — CA trust, join the overlay, enforce revocation — but the overlay phase runs a
// script that already carries the host's client certificate, so nothing has to be read
// back out of it and the operator has no key to paste: the tunnel authenticates as the
// identity Provenance just issued. When the host is moving off WireGuard, its interface and
// boot units are retired first, because both transports claim the same overlay address.
func (s *Service) certBootstrapScript(loginUser, caKeys, overlayIP, krlB64 string, hostID uuid.UUID, overlayName string, hb overlay.HostBringup, retireWG bool) string {
	steps := 2 // CA trust + overlay
	if retireWG {
		steps++
	}
	if krlB64 != "" {
		steps++
	}
	n := 0
	num := func() string {
		n++
		return fmt.Sprintf("%d/%d", n, steps)
	}

	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# Provenance — host bootstrap (no-install enrollment, " + overlayName + " overlay).\n")
	b.WriteString("# Holds this host's overlay client key: run it, then delete it.\n")
	b.WriteString("# Run as root, e.g.:  ssh -t USER@HOST 'sudo sh ~/prov-enroll.sh'\n")
	b.WriteString("set -e\n")
	b.WriteString(`if [ "$(id -u)" != 0 ]; then echo '[prov] must run as root (run: ssh -t USER@HOST "sudo sh ~/prov-enroll.sh")'; exit 1; fi` + "\n\n")

	b.WriteString(phase(num(), "installing SSH certificate trust",
		s.caTrustScript(loginUser, caKeys, hostID), "CA_OK", "CA trust") + "\n")
	// Join the new overlay BEFORE retiring the old one. The overlay phase aborts the
	// script if the tunnel does not come up, so a failed join leaves WireGuard exactly
	// as it was and the host stays reachable. The other order — which shipped first —
	// hands the host's only working transport to a tunnel that may never arrive, with
	// Provenance not in the loop to notice.
	b.WriteString(phase(num(), "joining the "+overlayName+" overlay",
		hb.Script, hb.Marker, overlayName+" tunnel") + "\n")
	if retireWG {
		b.WriteString(phase(num(), "retiring the WireGuard overlay",
			s.wgTeardownScript(), "WG_RETIRED", "WireGuard teardown") + "\n")
	}

	if krlB64 != "" {
		b.WriteString(fmt.Sprintf(`echo '[prov] %s enabling certificate revocation'
(
%s
) >/dev/null 2>&1 && echo '[prov] revocation enforced' || echo '[prov] WARN: revocation not enforced (continuing)'
`, num(), s.krlInstallScript(krlB64)))
	}

	b.WriteString(fmt.Sprintf(`
echo ''
echo '==================== PROVENANCE ===================='
echo 'Bootstrap complete. Overlay address: %s (%s)'
echo ''
echo 'Nothing to paste back — this tunnel authenticates with the'
echo 'certificate Provenance issued. Click Finish in the UI to verify.'
echo ''
echo '======================================================='
`, overlayIP, overlayName))
	return b.String()
}
