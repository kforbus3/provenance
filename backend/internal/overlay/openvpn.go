// Package overlay generates the FIPS OpenVPN overlay's server, client, and per-host
// configuration. It is the parallel sibling of the WireGuard enrollment path
// (internal/enrollment): selected only when PROV_OVERLAY=openvpn, so the default
// WireGuard overlay is completely untouched.
//
// The overlay has its own subnet/jump-IP (PROV_OVPN_SUBNET) but reuses the
// hosts.wg_address column for a host's assigned address, so the SSH gateway's address
// resolution needs no changes — a host is dialed at its overlay address whichever
// overlay assigned it. All configs here are the exact shape validated end-to-end
// against a real OpenVPN 2.6 / OpenSSL 3 server+client (ECDSA P-256 certs, TLS 1.2+,
// AES-256-GCM, ECDHE P-256 via tls-groups — no X25519).
package overlay

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
	"github.com/kforbus3/provenance/backend/internal/overlaypki"
)

// clientCertTTL is a managed host's OpenVPN client-cert lifetime. Long-lived (the
// overlay is persistent); rotation is a future migration step.
const clientCertTTL = 2 * 365 * 24 * time.Hour

// provDir is where overlay material lives on both the jump host and managed hosts.
const provDir = "/etc/openvpn/prov"

// OpenVPN builds the OpenVPN overlay's configuration from Provenance's settings + PKI.
type OpenVPN struct {
	cfg *config.Config
	pki certAuthority
	// HostPQCMode resolves the post-quantum policy a host's client config is
	// rendered with (its own, or Provenance's mode when it has none). Nil means
	// Provenance's mode for every host.
	HostPQCMode func(ctx context.Context, hostID uuid.UUID) cryptoprofile.PQCMode
}

// pqcMode is Provenance's own post-quantum mode, read live.
func (o *OpenVPN) pqcMode() cryptoprofile.PQCMode {
	return cryptoprofile.ModeOrOff(o.cfg.Live().PQCMode)
}

// hostMode is the post-quantum policy a host's client config is rendered with.
func (o *OpenVPN) hostMode(ctx context.Context, hostID uuid.UUID) cryptoprofile.PQCMode {
	if o.HostPQCMode != nil {
		return o.HostPQCMode(ctx, hostID)
	}
	return o.pqcMode()
}

// TLSLines is tlsLines for callers outside the package (the live re-key of a
// host's client).
func (o *OpenVPN) TLSLines(mode cryptoprofile.PQCMode) (versionMin, groups string) {
	lines := strings.Split(o.tlsLines(mode), "\n")
	return strings.TrimPrefix(lines[0], "tls-version-min "), strings.TrimPrefix(lines[1], "tls-groups ")
}

// tlsLines renders the control channel's TLS floor and key-exchange groups for a
// mode. off is byte for byte the classical pin this overlay always had. prefer puts
// the ML-KEM hybrids first and keeps the classical groups, so a peer whose OpenSSL
// predates 3.5 still connects (verified: a 3.5 server listing hybrids first and an
// OpenSSL 3.0 client negotiate P-256). require lists only hybrids, which exist only
// in TLS 1.3, so it says 1.3 as well.
func (o *OpenVPN) tlsLines(mode cryptoprofile.PQCMode) string {
	groups, _ := cryptoprofile.For(o.cfg.FIPSMode).OpenVPNGroups(mode)
	floor := "1.2"
	if mode == cryptoprofile.PQCRequire {
		floor = "1.3"
	}
	return "tls-version-min " + floor + "\ntls-groups " + groups
}

// RequiresPQGroups reports whether a rendered config asks for hybrid groups ONLY
// (require mode): those are what cannot fall back.
func RequiresPQGroups(conf string) bool {
	return strings.Contains(conf, "\ntls-version-min 1.3\n") && strings.Contains(conf, "MLKEM")
}

// PQGroupsGuard is the shell fragment that stops a config naming hybrid groups from
// reaching an OpenSSL that does not know them. It runs on the machine that will read
// the file, against the OpenSSL openvpn is actually linked with.
//
// The failure it prevents is total, not partial: OpenSSL before 3.5 does not skip an
// unknown group name, and openvpn exits at start with "Failed to set allowed TLS
// group list". For a client that is a host that never comes back; for the server,
// every host on the overlay. So a config that only PREFERS hybrids falls back to the
// classical groups here, and one that REQUIRES them stops before anything is written.
//
// check runs before any file is written; fallback after, with the file named.
func PQGroupsGuard(required bool) (check string, fallback func(file string) string) {
	req := "0"
	if required {
		req = "1"
	}
	check = `_pq_ossl=$(openvpn --version 2>/dev/null | sed -n 's/.*library versions: OpenSSL \([0-9]*\)\.\([0-9]*\).*/\1.\2/p' | head -1)
_pq_ok=0
case "$_pq_ossl" in
  3.[5-9]|3.[1-9][0-9]|[4-9].*|[1-9][0-9].*) _pq_ok=1 ;;
esac
if [ "$_pq_ok" = 0 ] && [ "` + req + `" = 1 ]; then
  echo "OVPN_PQ_UNSUPPORTED=OpenSSL ${_pq_ossl:-unknown}"
  exit 1
fi
`
	fallback = func(file string) string {
		return fmt.Sprintf(`if [ "$_pq_ok" = 0 ] && grep -q '^tls-groups .*MLKEM' %[1]s; then
  sed 's/^tls-groups .*/tls-groups %[2]s/; s/^tls-version-min 1\.3$/tls-version-min 1.2/' %[1]s > %[1]s.pq-tmp
  cat %[1]s.pq-tmp > %[1]s
  rm -f %[1]s.pq-tmp
  echo "OVPN_PQ_FALLBACK=OpenSSL ${_pq_ossl:-unknown}"
elif grep -q '^tls-groups .*MLKEM' %[1]s; then
  echo OVPN_PQ_GROUPS
fi
`, file, cryptoprofile.OpenVPNClassicalGroups())
	}
	return check, fallback
}

// certAuthority is the slice of the overlay PKI this package uses. It exists so the
// CRL path is reachable in a test: the concrete PKI needs a database to produce a
// signed list, and the behaviour worth pinning down here is that retiring a host
// PUBLISHES one, not how it is signed. *overlaypki.PKI satisfies it.
type certAuthority interface {
	EnsureCA(ctx context.Context) error
	CACertPEM() []byte
	IssueServer(cn string, dnsNames []string, ips []net.IP, ttl time.Duration) (certPEM, keyPEM []byte, err error)
	IssueClient(cn string, ttl time.Duration) (certPEM, keyPEM []byte, serial string, err error)
	RecordClient(ctx context.Context, hostID uuid.UUID, cn, serial string, notAfter time.Time) error
	CRLPEM(ctx context.Context) ([]byte, error)
}

func New(cfg *config.Config, pki *overlaypki.PKI) *OpenVPN {
	return &OpenVPN{cfg: cfg, pki: pki}
}

// subnetParts splits the OpenVPN overlay's own subnet ("10.101.0.0/24") into
// network + dotted netmask for the `server` directive and ccd `ifconfig-push`.
//
// This is deliberately NOT the WireGuard subnet. Both overlays terminate on the same
// jump host and each claims its jump address on its own interface, so sharing a
// subnet gives that host two connected routes for one prefix — resolved once by the
// kernel, for the whole prefix — and strands every host behind the losing interface.
func (o *OpenVPN) subnetParts() (network, netmask string, err error) {
	_, ipnet, err := net.ParseCIDR(o.cfg.OVPNSubnet)
	if err != nil {
		return "", "", fmt.Errorf("bad PROV_OVPN_SUBNET %q: %w", o.cfg.OVPNSubnet, err)
	}
	mask := ipnet.Mask
	if len(mask) != net.IPv4len {
		return "", "", fmt.Errorf("overlay subnet must be IPv4")
	}
	return ipnet.IP.String(), fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3]), nil
}

// Netmask returns the overlay subnet's dotted netmask (for ccd entries).
func (o *OpenVPN) Netmask() (string, error) {
	_, mask, err := o.subnetParts()
	return mask, err
}

// ServerConfig returns the jump-host OpenVPN server.conf. The server takes the
// first host of the subnet (OVPNJumpIP) as its own tun address and pins static
// per-host IPs from client-config-dir.
func (o *OpenVPN) ServerConfig() (string, error) {
	network, netmask, err := o.subnetParts()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`# Provenance OpenVPN overlay — jump-host server (FIPS). Managed by Provenance; do not edit.
dev tun
proto udp
port %d
ca %s/ca.crt
cert %s/server.crt
key %s/server.key
dh none
tls-server
%s
data-ciphers AES-256-GCM
data-ciphers-fallback AES-256-GCM
server %s %s
topology subnet
client-config-dir %s/ccd
# Revocation. Without this the server accepts ANY certificate the overlay CA ever
# signed, so a decommissioned host's client.crt/key — or a copy taken off it before
# it was wiped — reconnects and is issued a pool address. The file is re-read for
# each new connection, so pushing an updated list takes effect without a restart;
# already-established tunnels drop at their next renegotiation. OpenVPN refuses to
# start if this file is absent, which is why an empty CRL is still written.
crl-verify %s/crl.pem
keepalive 10 60
persist-key
persist-tun
verb 3
`, o.cfg.OVPNPort, provDir, provDir, provDir, o.tlsLines(o.pqcMode()), network, netmask, provDir, provDir), nil
}

// ClientConfig returns a managed host's client.ovpn (references the cert/key/ca
// files the install script writes next to it). Any port on `endpoint` is ignored —
// the overlay always dials the configured OVPNPort, never the WireGuard endpoint's.
func (o *OpenVPN) ClientConfig(endpoint string) string {
	return o.ClientConfigFor(endpoint, o.pqcMode())
}

// ClientConfigFor is ClientConfig rendered for a host's own post-quantum policy.
func (o *OpenVPN) ClientConfigFor(endpoint string, mode cryptoprofile.PQCMode) string {
	host := endpoint
	if h, _, err := net.SplitHostPort(endpoint); err == nil {
		host = h
	}
	port := o.cfg.OVPNPort
	return fmt.Sprintf(`# Provenance OpenVPN overlay — managed-host client (FIPS). Managed by Provenance; do not edit.
dev tun
proto udp
client
nobind
remote %s %d
ca %s/ca.crt
cert %s/client.crt
key %s/client.key
remote-cert-tls server
%s
data-ciphers AES-256-GCM
data-ciphers-fallback AES-256-GCM
persist-key
persist-tun
keepalive 10 60
verb 3
%s`, host, port, provDir, provDir, provDir, o.tlsLines(mode), o.clientIsolationDirectives())
}

// clientIsolationDirectives hooks the host-side peer-isolation script into the
// client config, or returns "" when isolation is off.
//
// This is OpenVPN's stand-in for WireGuard's AllowedIPs. A WireGuard peer entry is
// simultaneously a route table and an inbound source filter, so pinning it to the
// jump host isolates the host at its own end. OpenVPN has no equivalent: a client
// accepts whatever arrives down the tunnel. Without this, an OpenVPN deployment's
// isolation rests entirely on one iptables rule on the jump host — which fails open
// by design, and on a jump host Provenance does not own may never be applied at all.
//
// It runs on `up` rather than being written once at install because that is what
// makes it survive a reboot (a plain iptables rule does not) and what gives it the
// tunnel's actual device name, which OpenVPN assigns at runtime.
func (o *OpenVPN) clientIsolationDirectives() string {
	if !o.cfg.OverlayPeerIsolation {
		return ""
	}
	// script-security 2 is the minimum that lets OpenVPN run a user script. The
	// script is root-owned, 0700, and written by Provenance.
	return fmt.Sprintf("script-security 2\nup %s/peer-isolation.sh\n", provDir)
}

// hostIsolationScript renders the managed host's `up` script: everything arriving on
// or leaving via the tunnel that is not the jump host is dropped.
//
// The rules are scoped to $dev (the tun device OpenVPN just brought up) rather than
// to the overlay subnet. That matters — a subnet-scoped rule would also match the
// host talking to its OWN overlay address over loopback, breaking any local service
// bound to it. Interface-scoped rules leave loopback alone and need no knowledge of
// the device number.
//
// It always exits 0. With script-security 2 a failing `up` script aborts the tunnel,
// and a host that cannot filter is still a host Provenance must be able to reach — so this
// fails open like every other half of peer isolation, loudly, in the OpenVPN log.
func (o *OpenVPN) hostIsolationScript() string {
	if !o.cfg.OverlayPeerIsolation {
		return ""
	}
	jump := strings.TrimSpace(o.cfg.OVPNJumpIP)
	if net.ParseIP(jump) == nil {
		return ""
	}
	return fmt.Sprintf(`#!/bin/sh
# Provenance overlay peer isolation — managed-host side. Managed by Provenance; do not edit.
# OpenVPN runs this as the tunnel comes up, with $dev set to the tun device.
JUMP=%s
[ -n "$dev" ] || { echo "fleet: no \$dev; peer isolation NOT applied" >&2; exit 0; }
if ! command -v iptables >/dev/null 2>&1; then
  echo "fleet: iptables unavailable; peer isolation NOT applied" >&2; exit 0
fi
# The rules live in Provenance's own chains, flushed and refilled on every run. Inserting
# them directly into INPUT/OUTPUT was idempotent but not self-correcting: the rule
# names the jump host by address, so changing it (as moving the overlay onto its own
# subnet did) left the previous DROP in place, matching everything from the NEW jump
# host and blackholing the tunnel with no error anywhere. Flushing a chain we own
# removes the stale rule as a side effect of writing the current one.
for _c in PROV-OVPN-IN PROV-OVPN-OUT; do
  iptables -N "$_c" 2>/dev/null
  iptables -F "$_c" 2>/dev/null
done
# -C before -I on the jumps into those chains: this runs on every reconnect and must
# not stack duplicates.
iptables -C INPUT  -i "$dev" -j PROV-OVPN-IN 2>/dev/null || \
  iptables -I INPUT  1 -i "$dev" -j PROV-OVPN-IN 2>/dev/null || \
  echo "fleet: could not hook inbound peer isolation on $dev" >&2
iptables -C OUTPUT -o "$dev" -j PROV-OVPN-OUT 2>/dev/null || \
  iptables -I OUTPUT 1 -o "$dev" -j PROV-OVPN-OUT 2>/dev/null || \
  echo "fleet: could not hook outbound peer isolation on $dev" >&2
iptables -A PROV-OVPN-IN  ! -s "$JUMP"/32 -j DROP 2>/dev/null || \
  echo "fleet: could not apply inbound peer isolation on $dev" >&2
iptables -A PROV-OVPN-OUT ! -d "$JUMP"/32 -j DROP 2>/dev/null || \
  echo "fleet: could not apply outbound peer isolation on $dev" >&2
exit 0
`, jump)
}

// CCDEntry pins a client (by cert CN) to a static overlay address.
func (o *OpenVPN) CCDEntry(overlayIP string) (string, error) {
	mask, err := o.Netmask()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("ifconfig-push %s %s\n", overlayIP, mask), nil
}

// ClientCN returns the OpenVPN client common-name (and ccd filename) for a host —
// its stable UUID, so the pinned address can never be spoofed by a chosen hostname.
func ClientCN(hostID string) string { return "prov-h-" + hostID }

// EnsureJumpMaterial issues the jump-host OpenVPN server certificate (SAN = the
// jump endpoint host) and returns the CA cert + server cert/key PEM to install.
func (o *OpenVPN) EnsureJumpMaterial(ctx context.Context) (caPEM, certPEM, keyPEM []byte, err error) {
	host, _ := splitEndpoint(o.endpoint(), o.cfg.OVPNPort)
	var dns []string
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, ip)
	} else if host != "" {
		dns = append(dns, host)
	}
	certPEM, keyPEM, err = o.pki.IssueServer("prov-overlay-server", dns, ips, clientCertTTL)
	if err != nil {
		return nil, nil, nil, err
	}
	return o.pki.CACertPEM(), certPEM, keyPEM, nil
}

// IssueHostMaterial issues a managed host's client certificate (CN bound to the
// host UUID) and returns the CA + cert/key PEM plus the common name, recording it.
func (o *OpenVPN) IssueHostMaterial(ctx context.Context, hostID uuid.UUID) (caPEM, certPEM, keyPEM []byte, cn string, err error) {
	cn = ClientCN(hostID.String())
	certPEM, keyPEM, serial, err := o.pki.IssueClient(cn, clientCertTTL)
	if err != nil {
		return nil, nil, nil, "", err
	}
	_ = o.pki.RecordClient(ctx, hostID, cn, serial, time.Now().Add(clientCertTTL))
	return o.pki.CACertPEM(), certPEM, keyPEM, cn, nil
}

// JumpServerScript provisions and (idempotently) starts the OpenVPN server on the
// jump host: installs openvpn, writes the CA/server material + config + ccd dir, and
// starts the daemon only if it isn't already running (so re-enrollment never drops
// live tunnels).
// runningCheck renders a shell function that reports whether an openvpn process is
// running against confPath.
//
// It matches on the process NAME (pgrep -x openvpn) and then reads /proc/<pid>/cmdline
// to confirm the config, and it must keep doing both. The obvious `pgrep -f 'openvpn
// .*server.conf'` is what shipped, and it always answered yes: Provenance runs these
// scripts as `sh -c "<the whole script>"`, so the script's own shell has that exact
// command line in its argv and pgrep -f matches command lines. The server was
// therefore reported "already running" on every enrollment and never actually
// started — a whole overlay that had never once come up, with green steps behind it.
// pgrep -x matches comm, which is "sh", so it cannot match the caller.
//
// (The Docker validation harness missed this because it runs the script from a FILE:
// `sh jump-server.sh` puts nothing but the filename in argv.)
func runningCheck(fn, confPath string) string {
	return fmt.Sprintf(`%[1]s() {
  for _p in $(pgrep -x openvpn 2>/dev/null); do
    if tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -qF -- '%[2]s'; then return 0; fi
  done
  return 1
}
%[3]s() {
  for _p in $(pgrep -x openvpn 2>/dev/null); do
    if tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -qF -- '%[2]s'; then echo "$_p"; fi
  done
}
`, fn, confPath, strings.TrimSuffix(fn, "_running")+"_pids")
}

func (o *OpenVPN) JumpServerScript(caPEM, certPEM, keyPEM, crlPEM []byte, serverConf string) string {
	pqCheck, pqFallback := PQGroupsGuard(RequiresPQGroups(serverConf))
	return fmt.Sprintf(`set -e
_ovpn_force_restart=0
if ! command -v openvpn >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq openvpn >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q openvpn >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q openvpn >/dev/null 2>&1
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache openvpn >/dev/null 2>&1
  fi
fi
# The SERVER's version decides whether a FIPS client can use the tunnel at all.
#
# OpenVPN derives its data-channel keys from the TLS session. Up to 2.5 that is the
# TLS 1.0 PRF, which a FIPS policy forbids; 2.6 announces the modern TLS Exporter and
# uses that instead. Both ends have to support it, so a 2.6 FIPS client against a 2.5
# server completes the TLS handshake, receives its PUSH_REPLY, and then cannot make
# keys:
#
#   TLS Error: PRF calculation failed ... the policy does not allow it (e.g. running in
#   FIPS mode). The peer did not announce support for the modern TLS Export feature
#   TLS Error: generate_key_expansion failed
#
# The tunnel device comes up with the right address and carries nothing, the server
# logs an inactivity timeout every two minutes, and the error is on the CLIENT while
# the cause is the jump host -- which is why this is checked and reported here.
#
# Ubuntu 22.04 (the jump-host image) ships 2.5 and carries 2.6 in backports, the same
# one-line upgrade the managed-host installer already makes for FIPS hosts.
_ovpn_major_minor() {
  openvpn --version 2>/dev/null | head -1 | awk '{print $2}' | cut -d. -f1,2
}
_ovpn_is_26() {
  _v=$(_ovpn_major_minor)
  _maj=$(echo "$_v" | cut -d. -f1)
  _min=$(echo "$_v" | cut -d. -f2)
  [ -z "$_maj" ] && return 1
  if [ "$_maj" -gt 2 ] 2>/dev/null; then return 0; fi
  [ "$_maj" = "2" ] && [ -n "$_min" ] && [ "$_min" -ge 6 ] 2>/dev/null
}
if ! _ovpn_is_26; then
  echo "OVPN_SERVER_PRE26=$(_ovpn_major_minor)"
  if command -v apt-get >/dev/null 2>&1; then
    # Read, not sourced. '.' is a special builtin, so on a host with no
    # /etc/os-release the shell running this substitution EXITS -- the echo never
    # runs, the codename comes back empty, and the upgrade below is skipped with
    # nothing said about why. Sourcing also executes whatever the file contains, in
    # this shell, to obtain one value. The environment is honoured as a fallback so a
    # distribution that declares no codename can still be told which suite to use.
    _codename=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release 2>/dev/null | tr -d '"' | head -1)
    [ -n "$_codename" ] || _codename="${VERSION_CODENAME:-}"
    if [ -n "$_codename" ]; then
      apt-get update -qq >/dev/null 2>&1 || true
      apt-get install -y -qq -t "${_codename}-backports" openvpn >/dev/null 2>&1 || true
    fi
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q openvpn >/dev/null 2>&1 || true
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache -u openvpn >/dev/null 2>&1 || true
  fi
  if _ovpn_is_26; then
    # A new binary is not a new process: the running server keeps the old code until
    # it is restarted, so the upgrade has to force one.
    _ovpn_force_restart=1
    echo "OVPN_SERVER_UPGRADED=$(_ovpn_major_minor)"
  else
    echo "OVPN_SERVER_STILL_PRE26=$(_ovpn_major_minor)"
  fi
fi
echo "OVPN_SERVER_VERSION=$(_ovpn_major_minor)"
%[9]smkdir -p %[1]s/ccd
umask 077
cat > %[1]s/ca.crt <<'FLEOF'
%[2]sFLEOF
cat > %[1]s/server.crt <<'FLEOF'
%[3]sFLEOF
cat > %[1]s/server.key <<'FLEOF'
%[4]sFLEOF
# The CRL goes down BEFORE the config that names it: openvpn refuses to start when
# crl-verify points at a missing file, so the order is what keeps an upgrading
# deployment from failing to come back up.
cat > %[1]s/crl.pem <<'FLEOF'
%[5]sFLEOF
chmod 0644 %[1]s/crl.pem
cat > %[1]s/server.conf <<'FLEOF'
%[6]sFLEOF
%[10]s%[7]s%[8]s# Running is not the same as running THIS config.
#
# The check above answers "is there an openvpn serving this path", and re-enrollment
# leans on that so a live overlay is not dropped for nothing. But the config is
# rewritten every time, and openvpn reads it ONCE at start: when its contents change
# -- most consequentially the tunnel network -- the process goes on serving the old
# one from a file that says something else, and nothing anywhere reports a
# disagreement.
#
# That is not theoretical. Moving the OpenVPN overlay off the WireGuard subnet
# rewrote 'server 10.101.0.0' while the running server still enforced 10.100.0.0/24,
# so every client was pushed an address outside the server's own tunnel network:
#
#   MULTI ERROR: primary virtual IP for prov-h-8295... (10.101.0.2) violates tunnel
#   network/netmask constraint (10.100.0.0/255.255.255.0)
#   ... Inactivity timeout (--ping-restart), restarting
#
# The tunnel came up, carried traffic, and died every two minutes, while the jump
# host kept two routes for one prefix and this script kept reporting
# OVPN_SERVER_ALREADY_RUNNING. So the fingerprint of the config the daemon was
# actually STARTED with is kept beside it, and a change restarts the server.
#
# Only a change does. An unchanged config still takes the already-running path, which
# is what makes ordinary re-enrollment free of blips. The first run after an upgrade
# has no fingerprint to compare and restarts once: the alternative is assuming the
# running process matches a file nobody has checked, which is the bug above.
_ovpn_conf_changed=1
if [ -f %[1]s/server.conf.active ] && cmp -s %[1]s/server.conf %[1]s/server.conf.active; then
  _ovpn_conf_changed=0
fi
# An openvpn that was just upgraded is still the old code until it restarts.
if [ "$_ovpn_force_restart" = "1" ]; then _ovpn_conf_changed=1; fi
if ovpn_server_running && [ "$_ovpn_conf_changed" = "0" ]; then
  echo OVPN_SERVER_ALREADY_RUNNING
else
  if ovpn_server_running; then
    echo OVPN_SERVER_CONFIG_CHANGED
    for _p in $(ovpn_server_pids); do kill "$_p" 2>/dev/null || true; done
    _i=0
    while [ $_i -lt 10 ] && ovpn_server_running; do sleep 1; _i=$((_i+1)); done
    for _p in $(ovpn_server_pids); do kill -9 "$_p" 2>/dev/null || true; done
  fi
  # --daemon detaches before the tun/bind work, so its failures land nowhere unless
  # a log is named. That log is the only account of WHY a start failed, and it is
  # tailed into the enrollment step below.
  : > %[1]s/server.log
  openvpn --config %[1]s/server.conf --daemon prov-overlay \
    --writepid /run/prov-ovpn.pid --log-append %[1]s/server.log || true
  _i=0
  while [ $_i -lt 10 ]; do
    if ovpn_server_running; then break; fi
    sleep 1; _i=$((_i+1))
  done
  if ovpn_server_running; then
    # The fingerprint records what is RUNNING, so it is written only once a start
    # has taken. A failed start leaves the change pending and the next enrollment
    # tries again, rather than recording a config nothing is serving.
    cp %[1]s/server.conf %[1]s/server.conf.active 2>/dev/null || true
    echo OVPN_SERVER_STARTED
  else
    echo OVPN_SERVER_START_FAILED
    echo '--- openvpn server log ---'
    tail -n 15 %[1]s/server.log 2>/dev/null
  fi
fi`, provDir, string(caPEM), string(certPEM), string(keyPEM), string(crlPEM), serverConf,
		o.peerIsolationScript(), runningCheck("ovpn_server_running", provDir+"/server.conf"),
		pqCheck, pqFallback(provDir+"/server.conf"))
}

// JumpCRLScript replaces the revocation list on the jump host. No restart: the server
// re-reads crl-verify's file for each new connection, so a revoked certificate stops
// being accepted as soon as this lands. Written to a temporary file and moved into
// place so a connection arriving mid-write never reads a half-written list — which
// openvpn would treat as a broken CRL and, depending on version, refuse everything.
func (o *OpenVPN) JumpCRLScript(crlPEM []byte) string {
	return fmt.Sprintf(`set -e
mkdir -p %[1]s
cat > %[1]s/crl.pem.new <<'FLEOF'
%[2]sFLEOF
chmod 0644 %[1]s/crl.pem.new
mv -f %[1]s/crl.pem.new %[1]s/crl.pem
echo OVPN_CRL_UPDATED`, provDir, string(crlPEM))
}

// PurgeHostScript implements Overlay: retire the client, then destroy every file
// Provenance put under /etc/openvpn/prov — including the ones RetireHostScript renamed to
// .prov-disabled, which are a complete, working config and not merely a record of
// what was there.
func (o *OpenVPN) PurgeHostScript() HostBringup {
	retire := o.RetireHostScript()
	return HostBringup{
		Marker: "OVPN_PURGED",
		Script: retire.Script + fmt.Sprintf(`
# Everything Provenance wrote lives under one directory, so this is bounded by
# construction — no globbing outside it, and no other openvpn config is touched.
rm -f %[1]s/ca.crt %[1]s/client.crt %[1]s/client.key       %[1]s/client.ovpn %[1]s/client.ovpn.prov-disabled       %[1]s/peer-isolation.sh
rm -f /etc/openvpn/prov-overlay.conf /etc/openvpn/prov-overlay.conf.prov-disabled       /etc/openvpn/client/prov-overlay.conf /etc/openvpn/client/prov-overlay.conf.prov-disabled
rmdir %[1]s 2>/dev/null
if [ -e %[1]s ]; then
  echo "[prov] NOTE: %[1]s still holds files Provenance did not write; left in place"
fi
echo OVPN_PURGED`, provDir),
	}
}

// peerIsolationScript renders the fragment of JumpServerScript that keeps the
// OpenVPN overlay strict hub-and-spoke, or "" when isolation is turned off.
//
// OpenVPN's own `client-to-client` is already unset (the default), but that alone
// does NOT isolate clients under `topology subnet`: a packet from one client for
// another arrives on the server's tun, the kernel routes it straight back out the
// same tun (ip_forward is on so the jump host can route), and OpenVPN then hands
// it to the destination client. So the isolation has to be a forwarding rule, the
// same as for the WireGuard hub in deploy/testfabric/jumphost/entrypoint.sh.
//
// The rule matches on the overlay subnet rather than the interface, because
// OpenVPN picks its tun device number at runtime — the subnet is the one thing
// known here. Nothing Provenance does is affected: every connection it makes to a
// managed host is dialed FROM the jump host, so it leaves via OUTPUT and is not
// a forwarded flow.
//
// Idempotent (-C before -I) so re-enrollment cannot stack duplicate rules, and
// non-fatal under `set -e` so a jump host with no usable iptables still gets its
// OpenVPN server — it just reports the isolation it could not apply.
func (o *OpenVPN) peerIsolationScript() string {
	if !o.cfg.OverlayPeerIsolation {
		return ""
	}
	// Re-parse rather than interpolating the configured string: this value is going
	// into a shell command line, and ParseCIDR's normalized form is the only shape
	// that can come out. An unparseable subnet fails ServerConfig anyway, so
	// provisioning never reaches here with one.
	_, ipnet, err := net.ParseCIDR(o.cfg.OVPNSubnet)
	if err != nil {
		return ""
	}
	// The deny IS iptables, so provide it the same way this script provides openvpn.
	// Without it the jump host forwards freely between managed hosts and the only
	// signal is the OVPN_PEER_ISOLATION_FAILED line below — a security control that
	// goes missing quietly is the failure mode worth spending a package install on.
	return fmt.Sprintf(`if ! command -v iptables >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then { apt-get update -qq && apt-get install -y -qq iptables; } >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q iptables >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then yum install -y -q iptables >/dev/null 2>&1 || true
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache iptables >/dev/null 2>&1 || true
  fi
fi
if iptables -C FORWARD -s %[1]s -d %[1]s -j DROP >/dev/null 2>&1 \
   || iptables -I FORWARD 1 -s %[1]s -d %[1]s -j DROP >/dev/null 2>&1; then
  echo OVPN_PEER_ISOLATION_OK
else
  echo OVPN_PEER_ISOLATION_FAILED
fi
`, ipnet.String())
}

// JumpCCDScript pins a host's overlay address on the jump server by writing its ccd
// entry (read by the server when the client connects — no server restart needed).
func (o *OpenVPN) JumpCCDScript(cn, ccdEntry string) string {
	return fmt.Sprintf(`set -e
mkdir -p %[1]s/ccd
cat > %[1]s/ccd/%[2]s <<'FLEOF'
%[3]sFLEOF
echo OVPN_CCD_WRITTEN`, provDir, cn, ccdEntry)
}

// JumpCCDRemoveScript drops a host's pinned address from the server. The client
// certificate is left valid — a host moving to another transport has not been
// revoked, and re-enrolling it back onto this overlay should not need a new one —
// but with no ccd entry the server no longer holds an address for it.
func (o *OpenVPN) JumpCCDRemoveScript(cn string) string {
	return fmt.Sprintf(`if [ -f %[1]s/ccd/%[2]s ]; then rm -f %[1]s/ccd/%[2]s; echo OVPN_CCD_REMOVED; else echo OVPN_CCD_ABSENT; fi`,
		provDir, cn)
}

// RetireJump implements Overlay.
func (o *OpenVPN) RetireJump(ctx context.Context, hostID uuid.UUID, jumpRun RunFunc) (string, error) {
	out, err := jumpRun(o.JumpCCDRemoveScript(ClientCN(hostID.String())))
	if err != nil {
		return "", fmt.Errorf("remove the pinned address on the jump host: %v: %s", err, oneLine(out))
	}
	detail := ""
	if strings.Contains(out, "OVPN_CCD_REMOVED") {
		detail = "pinned overlay address removed from the openvpn server"
	}
	// Push the current revocation list too. Removing the ccd pin only takes away the
	// host's STATIC address — the server still authenticates any certificate the CA
	// signed and would hand out a pool address instead. The CRL is what actually stops
	// a retired host, or a copy of the key taken off it, from reconnecting.
	crlPEM, cerr := o.pki.CRLPEM(ctx)
	if cerr != nil {
		return detail, fmt.Errorf("build overlay CRL: %w", cerr)
	}
	cout, cerr := jumpRun(o.JumpCRLScript(crlPEM))
	if cerr != nil || !strings.Contains(cout, "OVPN_CRL_UPDATED") {
		return detail, fmt.Errorf("publish overlay CRL to the jump host: %v: %s", cerr, oneLine(cout))
	}
	if detail == "" {
		detail = "revocation list published to the openvpn server"
	} else {
		detail += "; revocation list published"
	}
	return detail, nil
}

// RetireHostScript implements Overlay: stop the client, keep it from restarting on
// boot, and set the config aside.
//
// The client material (ca/cert/key) is deliberately left in place — a host moved
// back later re-uses the certificate Provenance already issued it, and the files are
// root-only. The config is renamed rather than deleted so an operator can see what
// was retired, matching how the WireGuard teardown treats wg-quick's config.
func (o *OpenVPN) RetireHostScript() HostBringup {
	return HostBringup{
		Marker: "OVPN_RETIRED",
		Script: fmt.Sprintf(`set +e
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now openvpn@prov-overlay >/dev/null 2>&1
  systemctl disable --now openvpn-client@prov-overlay >/dev/null 2>&1
fi
# Whatever systemd did or did not manage, stop any daemon still running against
# this config. Matched by process NAME plus /proc: a command-line match would also
# hit this very script, whose own text contains the config path.
for _p in $(pgrep -x openvpn 2>/dev/null); do
  if tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -qF -- '%[1]s/client.ovpn'; then
    kill "$_p" 2>/dev/null
  fi
done
rm -f /run/prov-ovpn-client.pid
for f in /etc/openvpn/prov-overlay.conf /etc/openvpn/client/prov-overlay.conf; do
  [ -f "$f" ] && mv -f "$f" "$f.prov-disabled"
done
if [ -f %[1]s/client.ovpn ]; then mv -f %[1]s/client.ovpn %[1]s/client.ovpn.prov-disabled; fi
# Take the peer-isolation rules with it. They are scoped to the tunnel device, so
# once that device is gone they match nothing — but they are not harmless: tun0 is a
# name the kernel reuses, so the next VPN this host runs inherits a DROP naming a
# jump host it has never heard of. Leaving them also means an operator auditing the
# host finds Provenance rules for an overlay Provenance no longer uses.
if command -v iptables >/dev/null 2>&1; then
  for _pair in "INPUT PROV-OVPN-IN" "OUTPUT PROV-OVPN-OUT"; do
    set -- $_pair
    _chain=$1; _own=$2
    # Delete every jump into our chain, whatever device it names. Bounded so a
    # surprise from iptables can never spin here.
    _n=0
    while [ $_n -lt 20 ]; do
      _rule=$(iptables -S "$_chain" 2>/dev/null | grep -m1 -- "-j $_own" | sed "s/^-A $_chain //")
      [ -n "$_rule" ] || break
      iptables -D "$_chain" $_rule 2>/dev/null || break
      _n=$((_n+1))
    done
    iptables -F "$_own" 2>/dev/null
    iptables -X "$_own" 2>/dev/null
  done
fi
echo OVPN_RETIRED`, provDir),
	}
}

// HostInstallScript installs openvpn on a managed host, writes its client material +
// config, and brings up the persistent tunnel (systemd where available, else a
// backgrounded daemon).
func (o *OpenVPN) HostInstallScript(caPEM, certPEM, keyPEM []byte, clientConf, overlayIP string) string {
	pqCheck, pqFallback := PQGroupsGuard(RequiresPQGroups(clientConf))
	return fmt.Sprintf(`set -e
if ! command -v openvpn >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq openvpn >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q openvpn >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q openvpn >/dev/null 2>&1
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache openvpn >/dev/null 2>&1
  fi
fi
command -v openvpn >/dev/null 2>&1 || { echo OVPN_INSTALL_FAILED; exit 1; }

# On a FIPS host, OpenVPN must be able to fetch ciphers from the OpenSSL 3 FIPS
# provider. OpenVPN 2.5 cannot: it resolves ciphers against the default provider, so
# with fips+base active 'openvpn --show-ciphers' lists NOTHING and every
# --data-ciphers value is refused ("Unsupported cipher in --data-ciphers"). 2.6 uses
# the provider-aware fetch and works -- 18 ciphers on the same machine where 2.5 saw
# none. Ubuntu 22.04 ships 2.5 and carries 2.6 in backports, so the upgrade is one
# apt line; without it the overlay simply cannot come up, and the error an operator
# gets says nothing about versions.
if [ "$(cat /proc/sys/crypto/fips_enabled 2>/dev/null)" = "1" ] \
   && ! openvpn --show-ciphers 2>/dev/null | grep -qiE '^(AES|CHACHA)'; then
  echo OVPN_FIPS_NEEDS_PROVIDER_AWARE
  if command -v apt-get >/dev/null 2>&1; then
    # Read, not sourced. '.' is a special builtin, so on a host with no
    # /etc/os-release the shell running this substitution EXITS -- the echo never
    # runs, the codename comes back empty, and the upgrade below is skipped with
    # nothing said about why. Sourcing also executes whatever the file contains, in
    # this shell, to obtain one value. The environment is honoured as a fallback so a
    # distribution that declares no codename can still be told which suite to use.
    _codename=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release 2>/dev/null | tr -d '"' | head -1)
    [ -n "$_codename" ] || _codename="${VERSION_CODENAME:-}"
    if [ -n "$_codename" ]; then
      apt-get update -qq >/dev/null 2>&1 || true
      apt-get install -y -qq -t "${_codename}-backports" openvpn >/dev/null 2>&1 || true
    fi
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q openvpn >/dev/null 2>&1 || true
  fi
  if openvpn --show-ciphers 2>/dev/null | grep -qiE '^(AES|CHACHA)'; then
    echo "OVPN_FIPS_PROVIDER_FIXED=$(openvpn --version 2>/dev/null | head -1 | cut -d' ' -f2)"
  fi
fi
%[10]smkdir -p %[1]s
umask 077
cat > %[1]s/ca.crt <<'FLEOF'
%[2]sFLEOF
cat > %[1]s/client.crt <<'FLEOF'
%[3]sFLEOF
cat > %[1]s/client.key <<'FLEOF'
%[4]sFLEOF
cat > %[1]s/client.ovpn <<'FLEOF'
%[5]sFLEOF
%[11]s%[6]s%[7]s# A running client on a stale profile, for the same reason the server has this:
# openvpn reads its config once, so a client left running across a change (a new
# tunnel network, a reissued certificate, a moved jump host) keeps dialling the old
# one while the file beside it says otherwise. Stop it and let the activation below
# treat this as a fresh bring-up -- which also re-answers the systemd question, since
# which unit template owns the profile can change with the config.
_ovpn_client_conf_changed=1
if [ -f %[1]s/client.ovpn.active ] && cmp -s %[1]s/client.ovpn %[1]s/client.ovpn.active; then
  _ovpn_client_conf_changed=0
fi
if ovpn_client_running && [ "$_ovpn_client_conf_changed" = "1" ]; then
  echo OVPN_CLIENT_CONFIG_CHANGED
  systemctl stop openvpn-client@prov-overlay >/dev/null 2>&1 || true
  systemctl stop openvpn@prov-overlay >/dev/null 2>&1 || true
  for _p in $(ovpn_client_pids); do kill "$_p" 2>/dev/null || true; done
  _i=0
  while [ $_i -lt 10 ] && ovpn_client_running; do sleep 1; _i=$((_i+1)); done
  for _p in $(ovpn_client_pids); do kill -9 "$_p" 2>/dev/null || true; done
fi
if ! ovpn_client_running; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
    # BOTH locations, because the two unit templates read different ones and
    # which template exists depends on the distribution.
    #
    # This used to be "cp to /etc/openvpn/ else cp to /etc/openvpn/client/", and
    # on RHEL 9 the first branch always won -- /etc/openvpn exists there as the
    # parent of client/ and server/ -- so the config landed at the path only the
    # LEGACY openvpn@.service reads. RHEL 9 does not ship openvpn@.service at
    # all: EPEL's package provides openvpn-client@.service, whose unit says
    # WorkingDirectory=/etc/openvpn/client and --config %%i.conf.
    #
    # So the config went to a path nothing read, both unit attempts failed, and
    # the bare-daemon fallback below brought the tunnel up for that boot only.
    # Enrollment then saw a working tunnel and reported success. The host stayed
    # connected until it was rebooted, and came back with no overlay.
    mkdir -p /etc/openvpn/client 2>/dev/null || true
    # ONE config file, for the unit that is actually going to run it.
    #
    # Both were written before, so that whichever template the distribution had would
    # find one. On Debian and Ubuntu both exist -- and /etc/openvpn/*.conf is ALSO what
    # the legacy openvpn.service umbrella starts an instance for. So the host ended up
    # running two clients for the same profile, with the same certificate: they connect
    # to the server in turn, each kicking the other off, and the tunnel carries nothing.
    # The device is up with the right address the whole time, which is why this looked
    # like a server-side routing problem rather than two copies of the client fighting.
    cp %[1]s/client.ovpn /etc/openvpn/client/prov-overlay.conf 2>/dev/null || true
    # openvpn-client@ first: it is what current distributions ship. openvpn@ is
    # the legacy template, still present on older Debian/Ubuntu.
    if systemctl enable --now openvpn-client@prov-overlay >/dev/null 2>&1; then
      OVPN_PERSISTENT=1
      # Leave nothing for the legacy umbrella to pick up, and stop anything it has
      # already started from an earlier attempt.
      rm -f /etc/openvpn/prov-overlay.conf 2>/dev/null || true
      systemctl disable --now openvpn@prov-overlay >/dev/null 2>&1 || true
    elif cp %[1]s/client.ovpn /etc/openvpn/prov-overlay.conf 2>/dev/null && systemctl enable --now openvpn@prov-overlay >/dev/null 2>&1; then
      OVPN_PERSISTENT=1
      rm -f /etc/openvpn/client/prov-overlay.conf 2>/dev/null || true
    else
      # Last resort: a daemon that is running now and is enabled by nothing. It
      # is better than no tunnel, and it must not be mistaken for a configured
      # one -- so say so rather than letting the address check below report a
      # success that will not survive a reboot.
      systemctl disable openvpn-client@prov-overlay >/dev/null 2>&1 || true
      openvpn --config %[1]s/client.ovpn --daemon prov-overlay --writepid /run/prov-ovpn-client.pid --log-append %[1]s/client.log || true
      OVPN_PERSISTENT=0
    fi
  else
    : > %[1]s/client.log
    openvpn --config %[1]s/client.ovpn --daemon prov-overlay --writepid /run/prov-ovpn-client.pid --log-append %[1]s/client.log || true
    OVPN_PERSISTENT=0
  fi
else
  # Already running when this ran. Whether it is enabled is a separate question
  # from whether it is up, and it is the one that decides what happens at the
  # next reboot, so answer it rather than assuming.
  if systemctl is-enabled openvpn-client@prov-overlay >/dev/null 2>&1 ||
     systemctl is-enabled openvpn@prov-overlay >/dev/null 2>&1; then
    OVPN_PERSISTENT=1
  else
    OVPN_PERSISTENT=0
  fi
fi
# The tunnel is not up because a process started — it is up when the server has
# pushed this host its overlay address. Wait for that address to appear on a tun
# device and report what was actually observed. Reporting the address Provenance MEANT
# to assign, off a script that printed success unconditionally, is what let a
# never-configured overlay pass for a working one.
#
# The window is generous because the first connect legitimately takes time: DNS, a
# NAT hairpin when the host sits on the jump host's LAN, and openvpn's own retry
# backoff after any attempt that lands while the server is restarting. A 20s window
# failed enrollments whose tunnel then came up seconds later and stayed up — the
# worst outcome, since the operator is told it did not work while it did.
#
# It waits for the address the server was told to pin, not merely for any tun
# device, so a bring-up on a pool address (the ccd entry not applying) is not
# mistaken for success — but whatever was seen is reported either way.
OVPN_WANT=%[8]s
OVPN_IP=
_i=0
while [ $_i -lt 60 ]; do
  for _a in $(ip -4 -br addr show 2>/dev/null | awk '$1 ~ /^(tun|tap)/ {print $3}' | cut -d/ -f1); do
    if [ "$_a" = "$OVPN_WANT" ]; then OVPN_IP=$_a; break; fi
    if [ -z "$OVPN_IP" ]; then OVPN_IP=$_a; fi
  done
  if [ -n "$OVPN_WANT" ] && [ "$OVPN_IP" = "$OVPN_WANT" ]; then break; fi
  if [ -z "$OVPN_WANT" ] && [ -n "$OVPN_IP" ]; then break; fi
  sleep 1; _i=$((_i+1))
done
echo "OVPN_WAITED=${_i}s"
if [ -n "$OVPN_IP" ]; then
  echo "OVPN_HOST_IP=$OVPN_IP"
  # Up now is not the same as up after a reboot, and only one of those is what
  # "enrolled" is supposed to mean. A tunnel started by the bare-daemon fallback
  # is enabled by nothing and disappears at the next boot, which is exactly how a
  # host that had been reachable for days came back with no overlay.
  if [ "${OVPN_PERSISTENT:-0}" = "1" ]; then
    echo OVPN_HOST_PERSISTENT
  else
    echo OVPN_HOST_NOT_PERSISTENT
  fi
%[9]s  # Same rule as the server: the fingerprint describes what is RUNNING, so it is
  # written only where a tunnel was actually observed. A profile that did not come
  # up stays "changed" and is retried rather than recorded as live.
  cp %[1]s/client.ovpn %[1]s/client.ovpn.active 2>/dev/null || true
  echo OVPN_HOST_CONFIGURED
else
  # Diagnostics only — nothing here may abort the script. "set -e" is still on, and
  # journalctl/systemctl status exit non-zero for a unit that is merely inactive:
  # that killed this block before it printed anything, so a failed enrollment showed
  # an empty log and said nothing about why.
  set +e
  echo OVPN_HOST_NO_TUNNEL
  # Does this host's OpenVPN have ANY usable data cipher? On a FIPS-enabled Ubuntu
  # 22.04 the answer is none: OpenVPN 2.5 does not query the OpenSSL 3 FIPS provider
  # for ciphers, so every --data-ciphers value is refused ("Unsupported cipher in
  # --data-ciphers") and no tunnel can ever come up. That is a property of the
  # platform, not of this configuration, and the raw OpenVPN log does not say so --
  # an operator reading "NCP cipher list contains unsupported ciphers" has no way to
  # get from there to "your distribution's OpenVPN cannot see the FIPS module".
  if ! openvpn --show-ciphers 2>/dev/null | grep -qiE "^(AES|CHACHA)"; then
    echo OVPN_NO_CIPHERS
    if [ "$(cat /proc/sys/crypto/fips_enabled 2>/dev/null)" = "1" ]; then
      echo "OVPN_DIAGNOSIS=this host runs FIPS mode and its OpenVPN ($(openvpn --version 2>/dev/null | head -1 | cut -d\  -f2)) reports no usable data ciphers. OpenVPN 2.5 resolves ciphers against OpenSSL's default provider, which a FIPS host does not have active; 2.6 fetches them provider-aware and works. Install OpenVPN 2.6 or newer -- on Ubuntu 22.04: apt install -t jammy-backports openvpn -- and enroll again."
    else
      echo "OVPN_DIAGNOSIS=this host's OpenVPN reports no usable data ciphers, so no tunnel can be established. Check that its OpenSSL providers are configured (openvpn --show-ciphers lists nothing)."
    fi
  fi
  # Keys that cannot be derived, which reads as an OpenSSL problem on this host and is
  # not one.
  #
  # Pre-2.6 OpenVPN expands data-channel keys with the TLS 1.0 PRF. A FIPS policy
  # forbids it, and 2.6's replacement (the TLS Exporter) has to be supported by BOTH
  # ends -- so a FIPS host talking to a 2.5 jump host completes the TLS handshake,
  # receives its address, and then fails here. The tunnel device is up with the correct
  # address and carries nothing. Every symptom is on this host; the fix is on the other
  # one, and nothing in the raw error says so.
  if journalctl -u openvpn@prov-overlay -u openvpn-client@prov-overlay -n 200 --no-pager 2>/dev/null | grep -q 'PRF calculation failed' ||
     grep -q 'PRF calculation failed' %[1]s/client.log 2>/dev/null; then
    echo OVPN_PEER_TOO_OLD
    echo "OVPN_DIAGNOSIS=this host runs FIPS mode and the jump host's OpenVPN is older than 2.6, so the data-channel keys cannot be derived: pre-2.6 uses the TLS 1.0 PRF, which FIPS forbids, and only 2.6 offers the replacement. The tunnel connects and carries nothing. Upgrade OpenVPN on the JUMP HOST to 2.6 or newer (Ubuntu 22.04: apt install -t jammy-backports openvpn), restart its server, and enroll again. This host's OpenVPN is $(openvpn --version 2>/dev/null | head -1 | cut -d\  -f2)."
  fi
  # The address the client was told to dial. When the tunnel never comes up this is
  # almost always the answer — the server's UDP port is not reachable from here —
  # and it is not otherwise visible to whoever reads the enrollment error.
  echo "OVPN_REMOTE=$(awk '/^remote /{print $2\":\"$3; exit}' %[1]s/client.ovpn 2>/dev/null)"
  echo '--- openvpn client log ---'
  if [ -s %[1]s/client.log ]; then
    tail -n 20 %[1]s/client.log
  else
    echo '(no client.log: started under systemd — unit state follows)'
    systemctl --no-pager --lines=20 status openvpn@prov-overlay 2>/dev/null
    systemctl --no-pager --lines=20 status openvpn-client@prov-overlay 2>/dev/null
    journalctl -u openvpn@prov-overlay -u openvpn-client@prov-overlay -n 20 --no-pager 2>/dev/null
  fi
  # The verdict is the marker, not the exit status: these diagnostics all exit
  # non-zero for an inactive unit, and letting that become the script's status buried
  # the report under a bare "Process exited with status 1".
  true
fi`, provDir, string(caPEM), string(certPEM), string(keyPEM), clientConf,
		o.hostIsolationInstall(), runningCheck("ovpn_client_running", provDir+"/client.ovpn"), overlayIP,
		o.hostIsolationApply(), pqCheck, pqFallback(provDir+"/client.ovpn"))
}

// hostIsolationInstall renders the fragment of HostInstallScript that lays down the
// `up` script the client config references, and makes sure the host can actually run
// it. Written before the tunnel is started, so the very first connect is already
// isolated — there is no window in which the host is up on the overlay without its
// filter.
//
// iptables is a REQUIREMENT of this overlay's isolation, not an assumption. OpenVPN
// has no AllowedIPs: a filter on the tunnel device is the only thing isolating the
// host at its own end, and the up script deliberately fails open when iptables is
// missing (under script-security 2 a failing up script aborts the tunnel, and an
// unreachable host is worse than an unfiltered one). The consequence is that a host
// without iptables joins the overlay silently unisolated, with the only trace a line
// in its own OpenVPN log. So install it the same way openvpn itself is installed, and
// say so when that fails.
func (o *OpenVPN) hostIsolationInstall() string {
	body := o.hostIsolationScript()
	if body == "" {
		return ""
	}
	return fmt.Sprintf(`if ! command -v iptables >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then { apt-get update -qq && apt-get install -y -qq iptables; } >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q iptables >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then yum install -y -q iptables >/dev/null 2>&1 || true
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache iptables >/dev/null 2>&1 || true
  fi
fi
command -v iptables >/dev/null 2>&1 || echo OVPN_IPTABLES_MISSING
cat > %[1]s/peer-isolation.sh <<'FLEOF'
%[2]sFLEOF
chmod 0700 %[1]s/peer-isolation.sh
`, provDir, body)
}

// hostIsolationApply renders the fragment that APPLIES peer isolation once the tunnel
// is confirmed up, or "" when isolation is off.
//
// Writing the `up` script is not the same as running it. On a re-enrollment the client
// is usually already running — the unit is enabled and active, so `systemctl enable
// --now` is a no-op — and openvpn only runs `up` when a tunnel comes up. So the script
// was rewritten on every enrollment and applied on almost none of them: a host that
// first connected without iptables, or under a build whose rules were wrong, stayed
// unisolated indefinitely with nothing to show for it. Running it here makes
// enrollment the thing that guarantees the filter, rather than a tunnel restart that
// may never happen.
func (o *OpenVPN) hostIsolationApply() string {
	if o.hostIsolationScript() == "" {
		return ""
	}
	return fmt.Sprintf(`  if [ -x %[1]s/peer-isolation.sh ]; then
    OVPN_DEV=$(ip -4 -br addr show 2>/dev/null | awk -v ip="$OVPN_IP" '$1 ~ /^(tun|tap)/ && $3 ~ "^"ip"/" {print $1; exit}')
    if [ -n "$OVPN_DEV" ]; then
      dev="$OVPN_DEV" %[1]s/peer-isolation.sh >/dev/null 2>&1 || true
    fi
    # Report what is in place, not that the script ran: it fails open by design, so a
    # clean run and an unisolated host look identical from here.
    if iptables -S PROV-OVPN-IN >/dev/null 2>&1; then
      echo OVPN_ISOLATION_OK
    else
      echo OVPN_ISOLATION_MISSING
    fi
  fi
`, provDir)
}

// endpoint returns the OpenVPN endpoint managed hosts dial: the DB/settings value
// isn't overlay-specific, so reuse the WG jump endpoint's host with the OVPN port.
func (o *OpenVPN) endpoint() string {
	ep := o.cfg.WGJumpEndpoint
	if ep == "" {
		ep = o.cfg.JumpHost
	}
	host, _ := splitEndpoint(ep, o.cfg.OVPNPort)
	return net.JoinHostPort(host, fmt.Sprintf("%d", o.cfg.OVPNPort))
}

// splitEndpoint parses "host:port"; falls back to defPort when no port is given.
func splitEndpoint(endpoint string, defPort int) (string, int) {
	if h, p, err := net.SplitHostPort(endpoint); err == nil {
		var port int
		// On a parse failure port stays 0 and falls back to defPort just below.
		_, _ = fmt.Sscanf(p, "%d", &port)
		if port == 0 {
			port = defPort
		}
		return h, port
	}
	return strings.TrimSpace(endpoint), defPort
}
