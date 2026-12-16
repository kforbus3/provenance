package overlay

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kforbus3/provenance/backend/internal/cryptoprofile"
)

func modeCfg(mode string, fips bool) *OpenVPN {
	c := testCfg()
	c.PQCMode = mode
	c.FIPSMode = fips
	return New(c, nil)
}

// off must render exactly the classical pin the overlay has always had: a
// deployment that never touches the setting sees no change on any host.
func TestOffRendersTheClassicalPin(t *testing.T) {
	o := modeCfg("off", false)
	srv, err := o.ServerConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, conf := range []string{srv, o.ClientConfig("jump:1194")} {
		if !strings.Contains(conf, "tls-version-min 1.2\ntls-groups secp256r1:secp384r1\n") {
			t.Errorf("off changed the TLS lines:\n%s", conf)
		}
		if strings.Contains(conf, "MLKEM") {
			t.Error("off names a hybrid group")
		}
	}
}

func TestPreferAndRequireRenderHybridGroups(t *testing.T) {
	o := modeCfg("prefer", false)
	srv, _ := o.ServerConfig()
	if !strings.Contains(srv, "tls-version-min 1.2\ntls-groups X25519MLKEM768:SecP256r1MLKEM768:secp256r1:secp384r1\n") {
		t.Errorf("prefer server:\n%s", srv)
	}
	if RequiresPQGroups(srv) {
		t.Error("prefer must be able to fall back")
	}
	cli := o.ClientConfigFor("jump:1194", cryptoprofile.PQCRequire)
	if !strings.Contains(cli, "tls-version-min 1.3\ntls-groups X25519MLKEM768:SecP256r1MLKEM768\n") || !RequiresPQGroups(cli) {
		t.Errorf("require client:\n%s", cli)
	}
	f := modeCfg("prefer", true)
	if srv, _ := f.ServerConfig(); strings.Contains(srv, "X25519") || !strings.Contains(srv, "SecP256r1MLKEM768") {
		t.Errorf("FIPS prefer must use the NIST-curve hybrids only:\n%s", srv)
	}
}

// runGuard runs the guard against a fake openvpn reporting libVersion, on a config
// file holding conf, and returns the output, exit error and resulting file.
func runGuard(t *testing.T, required bool, libVersion, conf string) (out, file string, err error) {
	t.Helper()
	dir := t.TempDir()
	fake := filepath.Join(dir, "openvpn")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho 'OpenVPN 2.6.14 x86_64-pc-linux-gnu [SSL (OpenSSL)]'\n"+
		"echo 'library versions: OpenSSL "+libVersion+" 1 Jul 2025, LZO 2.10'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	check, fallback := PQGroupsGuard(required)
	cmd := exec.Command("sh", "-c", "set -e\n"+check+fallback(path)+"echo GUARD_DONE\n")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	b, err := cmd.CombinedOutput()
	got, _ := os.ReadFile(path)
	return string(b), string(got), err
}

// The failure the guard exists for: OpenSSL older than 3.5 does not skip a group
// name it does not know -- openvpn exits "Failed to set allowed TLS group list"
// (seen on Debian 12, OpenSSL 3.0.22). A preferring config must fall back to the
// classical groups instead of taking the tunnel down.
func TestGuardFallsBackOnOldOpenSSL(t *testing.T) {
	conf := modeCfg("prefer", false).ClientConfigFor("jump:1194", cryptoprofile.PQCPrefer)
	out, got, err := runGuard(t, false, "3.0.22", conf)
	if err != nil || !strings.Contains(out, "OVPN_PQ_FALLBACK=OpenSSL 3.0") || !strings.Contains(out, "GUARD_DONE") {
		t.Fatalf("fallback did not happen: %v\n%s", err, out)
	}
	if strings.Contains(got, "MLKEM") || !strings.Contains(got, "tls-groups secp256r1:secp384r1") {
		t.Errorf("file still names hybrid groups:\n%s", got)
	}
}

// require cannot fall back: it stops before anything else runs.
func TestGuardRefusesRequireOnOldOpenSSL(t *testing.T) {
	conf := modeCfg("prefer", false).ClientConfigFor("jump:1194", cryptoprofile.PQCRequire)
	out, _, err := runGuard(t, true, "3.0.22", conf)
	if err == nil || !strings.Contains(out, "OVPN_PQ_UNSUPPORTED=OpenSSL 3.0") || strings.Contains(out, "GUARD_DONE") {
		t.Fatalf("require on OpenSSL 3.0 was not refused: %v\n%s", err, out)
	}
}

func TestGuardKeepsHybridGroupsOnOpenSSL35(t *testing.T) {
	for _, v := range []string{"3.5.10", "3.6.0", "3.10.1", "4.0.0"} {
		conf := modeCfg("prefer", false).ClientConfigFor("jump:1194", cryptoprofile.PQCPrefer)
		out, got, err := runGuard(t, false, v, conf)
		if err != nil || !strings.Contains(out, "OVPN_PQ_GROUPS") || !strings.Contains(got, "X25519MLKEM768") {
			t.Errorf("OpenSSL %s: %v\n%s", v, err, out)
		}
	}
}
