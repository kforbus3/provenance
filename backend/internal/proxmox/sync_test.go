package proxmox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/secretbox"
)

var sealer = []byte("test-ca-passphrase-0123456789")

// fakePVE serves the API paths the syncer reads, shaped like vhost's real
// responses (PVE 9.3, 2026-12-09) -- including the agent's {"result": …} inside
// the API's {"data": …}.
type fakePVE struct {
	mu       sync.Mutex
	fail     bool
	authSeen string
	now      time.Time
}

func (f *fakePVE) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.authSeen = r.Header.Get("Authorization")
		if f.fail {
			http.Error(w, "proxy error", http.StatusBadGateway)
			return
		}
		if f.authSeen != "PVEAPIToken=provenance@pve!audit=s3cret" {
			http.Error(w, "authentication failure", http.StatusUnauthorized)
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/api2/json")
		if q := r.URL.RawQuery; q != "" {
			p += "?" + q
		}
		data, ok := f.route(p)
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	})
}

func (f *fakePVE) route(p string) (any, bool) {
	day := func(d int) int64 { return f.now.Add(-time.Duration(d) * 24 * time.Hour).Unix() }
	switch p {
	case "/version":
		return map[string]any{"version": "9.3.1"}, true
	case "/nodes":
		return []any{map[string]any{"node": "vhost", "status": "online"}}, true
	case "/cluster/resources?type=vm":
		return []any{
			map[string]any{"vmid": 109, "node": "vhost", "name": "HomeAssistant", "type": "qemu", "status": "running", "maxdisk": 0, "template": 0},
			map[string]any{"vmid": 124, "node": "vhost", "name": "devbox", "type": "qemu", "status": "running", "maxdisk": 171798691840},
			map[string]any{"vmid": 107, "node": "vhost", "name": "Docker", "type": "qemu", "status": "running"},
			map[string]any{"vmid": 102, "node": "vhost", "name": "DebianDesktop", "type": "qemu", "status": "stopped"},
			map[string]any{"vmid": 130, "node": "vhost", "name": "pihole", "type": "lxc", "status": "running", "maxdisk": 8 << 30, "disk": 7900 << 20},
		}, true
	case "/nodes/vhost/qemu/109/config":
		return map[string]any{"agent": "1", "efidisk0": "nas_vm_storage:109/vm-109-disk-1.raw,efitype=4m,size=528K",
			"ide2": "none,media=cdrom", "scsi0": "nas_vm_storage:109/vm-109-disk-2.raw,size=32G", "name": "HomeAssistant"}, true
	case "/nodes/vhost/qemu/124/config":
		return map[string]any{"agent": "enabled=1,fstrim_cloned_disks=1", "ide2": "nas_vm_storage:124/vm-124-cloudinit.qcow2,media=cdrom",
			"scsi0": "nas_vm_storage:124/vm-124-disk-0.raw,size=160G"}, true
	case "/nodes/vhost/qemu/107/config":
		return map[string]any{"agent": "0", "scsi0": "nas_vm_storage:107/vm-107-disk-0.raw,size=500G"}, true
	case "/nodes/vhost/qemu/102/config":
		return map[string]any{"agent": "1", "scsi0": "nas_vm_storage:102/vm-102-disk-1.raw,size=80G",
			"unused0": "nas_vm_storage:102/vm-102-disk-0.raw"}, true
	case "/nodes/vhost/lxc/130/config":
		return map[string]any{"rootfs": "local-zfs:subvol-130-disk-0,size=8G"}, true
	case "/nodes/vhost/qemu/109/agent/get-fsinfo":
		return map[string]any{"result": []any{
			map[string]any{"mountpoint": "/tmp", "name": "zram2", "type": "ext4", "total-bytes": 14540800, "used-bytes": 81920},
			map[string]any{"mountpoint": "/mnt/data", "name": "sda8", "type": "ext4", "total-bytes": 31675576320, "used-bytes": 30400000000},
			map[string]any{"mountpoint": "/mnt/boot", "name": "sda1", "type": "vfat", "total-bytes": 33470464, "used-bytes": 759808},
			map[string]any{"mountpoint": "/", "name": "sda3", "type": "erofs", "total-bytes": 231186432, "used-bytes": 231186432},
		}}, true
	case "/nodes/vhost/qemu/109/agent/network-get-interfaces":
		return map[string]any{"result": []any{
			map[string]any{"name": "lo", "ip-addresses": []any{map[string]any{"ip-address": "127.0.0.1"}}},
			map[string]any{"name": "enp0s18", "ip-addresses": []any{map[string]any{"ip-address": "10.0.2.50"},
				map[string]any{"ip-address": "fe80::1"}}},
		}}, true
	case "/nodes/vhost/qemu/124/agent/get-fsinfo":
		return map[string]any{"result": []any{
			map[string]any{"mountpoint": "/boot/efi", "type": "vfat", "total-bytes": 129718272, "used-bytes": 9322496},
			map[string]any{"mountpoint": "/", "type": "ext4", "total-bytes": 161967939584, "used-bytes": 108074844160},
		}}, true
	case "/nodes/vhost/qemu/124/agent/network-get-interfaces":
		return map[string]any{"result": []any{
			map[string]any{"name": "eth0", "ip-addresses": []any{map[string]any{"ip-address": "10.0.2.241"}}},
			map[string]any{"name": "wgfleet", "ip-addresses": []any{map[string]any{"ip-address": "10.100.0.2"}}},
		}}, true
	case "/storage":
		return []any{
			map[string]any{"storage": "nas_backup_10g", "content": "backup", "shared": 1, "type": "nfs"},
			map[string]any{"storage": "nas_vm_storage", "content": "images", "shared": 1, "type": "nfs"},
			map[string]any{"storage": "nas_iso_10g", "content": "iso", "shared": 1, "type": "nfs"},
		}, true
	case "/nodes/vhost/storage/nas_backup_10g/content?content=backup":
		return []any{
			map[string]any{"volid": "nas_backup_10g:backup/vzdump-qemu-100-2026_09_13-01_00_10.vma.zst", "vmid": 100, "size": 1585773174, "ctime": day(87)},
			map[string]any{"volid": "nas_backup_10g:backup/vzdump-qemu-109-2026_11_29-01_00_04.vma.zst", "vmid": 109, "size": 7 << 30, "ctime": day(10)},
			map[string]any{"volid": "nas_backup_10g:backup/vzdump-qemu-109-2026_12_06-01_00_09.vma.zst", "vmid": 109, "size": 7 << 30, "ctime": day(3)},
			map[string]any{"volid": "nas_backup_10g:backup/vzdump-qemu-124-2026_11_22-01_00_09.vma.zst", "vmid": "124", "size": 20 << 30, "ctime": day(17)},
		}, true
	case "/nodes/vhost/storage/nas_vm_storage/content?content=images":
		return []any{
			map[string]any{"volid": "nas_vm_storage:109/vm-109-disk-1.raw", "vmid": 109, "size": 540672, "ctime": day(400)},
			map[string]any{"volid": "nas_vm_storage:109/vm-109-disk-2.raw", "vmid": 109, "size": 32 << 30, "ctime": day(400)},
			map[string]any{"volid": "nas_vm_storage:124/vm-124-disk-0.raw", "vmid": 124, "size": 160 << 30, "ctime": day(40)},
			map[string]any{"volid": "nas_vm_storage:124/vm-124-cloudinit.qcow2", "vmid": 124, "size": 4194304, "ctime": day(40)},
			map[string]any{"volid": "nas_vm_storage:107/vm-107-disk-0.raw", "vmid": 107, "size": 500 << 30, "ctime": day(400)},
			map[string]any{"volid": "nas_vm_storage:102/vm-102-disk-1.raw", "vmid": 102, "size": 80 << 30, "ctime": day(500)},
			map[string]any{"volid": "nas_vm_storage:102/vm-102-disk-0.raw", "vmid": 102, "size": 540672, "ctime": day(500)},
			map[string]any{"volid": "nas_vm_storage:118/vm-118-disk-0.raw", "vmid": 118, "size": 64 << 30, "ctime": day(90)},
		}, true
	case "/cluster/backup":
		return []any{map[string]any{"id": "job1", "enabled": 1, "all": 1, "exclude": "107", "schedule": "sun 01:00",
			"storage": "nas_backup_10g", "type": "vzdump"}}, true
	}
	return nil, false
}

type memStore struct {
	settings map[string][]byte
	hosts    []models.Host
}

func (m *memStore) GetSetting(_ context.Context, k string) (json.RawMessage, error) {
	return m.settings[k], nil
}
func (m *memStore) SetSetting(_ context.Context, k string, v any) error {
	b, err := json.Marshal(v)
	m.settings[k] = b
	return err
}
func (m *memStore) AllHosts(context.Context) ([]models.Host, error) { return m.hosts, nil }

func setup(t *testing.T) (*Syncer, *memStore, *fakePVE, *httptest.Server) {
	t.Helper()
	f := &fakePVE{now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	srv := httptest.NewTLSServer(f.handler())
	t.Cleanup(srv.Close)
	st := &memStore{settings: map[string][]byte{}, hosts: []models.Host{
		{ID: uuid.New(), Hostname: "devbox", Address: "10.0.2.241"},
		{ID: uuid.New(), Hostname: "docker.homenet.com", Address: "10.0.2.132"},
	}}
	s := New(st, sealer, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.now = func() time.Time { return f.now }
	if _, err := s.SaveSettings(context.Background(), Settings{Enabled: true, APIURL: srv.URL,
		TokenID: "provenance@pve!audit", TokenSecret: "s3cret", CACert: certPEM(srv.Certificate().Raw)}); err != nil {
		t.Fatalf("save settings: %v", err)
	}
	return s, st, f, srv
}

func guest(snap Snapshot, vmid int) *Guest {
	for i := range snap.Guests {
		if snap.Guests[i].VMID == vmid {
			return &snap.Guests[i]
		}
	}
	return nil
}

func TestASyncReadsGuestsFilesystemsBackupsAndOrphans(t *testing.T) {
	s, _, f, _ := setup(t)
	if err := s.Sync(context.Background()); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if f.authSeen != "PVEAPIToken=provenance@pve!audit=s3cret" {
		t.Fatalf("auth header = %q", f.authSeen)
	}
	snap := s.LoadSnapshot(context.Background())
	if snap.Error != "" || snap.Version != "9.3.1" || len(snap.Guests) != 5 || snap.SyncedAt == nil {
		t.Fatalf("snapshot = %+v", snap)
	}

	ha := guest(snap, 109)
	if !ha.Agent || len(ha.Filesystems) != 1 {
		t.Fatalf("Home Assistant filesystems = %+v (the erofs root, the 32 MB boot partition and the 14 MB zram /tmp are not disks that fill)", ha.Filesystems)
	}
	if tf := ha.TightestFS(); tf == nil || tf.Mount != "/mnt/data" || tf.FreePct() > 5 {
		t.Fatalf("tightest = %+v", tf)
	}
	if ha.HostID != nil || strings.Join(ha.IPs, ",") != "10.0.2.50" {
		t.Fatalf("HA must not match a host, and loopback/link-local must be dropped: %+v", ha)
	}
	if ha.Backups != 2 || ha.LastBackupAt == nil || !ha.LastBackupAt.Equal(f.now.Add(-3*24*time.Hour).Truncate(time.Second)) ||
		ha.BackupJob != "sun 01:00" {
		t.Fatalf("HA backups = %d last=%v job=%q", ha.Backups, ha.LastBackupAt, ha.BackupJob)
	}

	if dev := guest(snap, 124); dev.HostID == nil || dev.Hostname != "devbox" || dev.MatchBy != "address" ||
		len(dev.Filesystems) != 1 || dev.Backups != 1 {
		t.Fatalf("devbox = %+v", dev)
	}
	if dk := guest(snap, 107); dk.Hostname != "docker.homenet.com" || dk.MatchBy != "name" || dk.Agent ||
		!strings.Contains(dk.AgentError, "not enabled") || dk.BackupJob != "" {
		t.Fatalf("Docker = %+v (matched by name; excluded from the job)", dk)
	}
	if ct := guest(snap, 130); !ct.Agent || len(ct.Filesystems) != 1 || ct.TightestFS().FreePct() > 5 {
		t.Fatalf("container rootfs = %+v", ct)
	}

	kinds := map[string]string{}
	for _, o := range snap.Orphans {
		kinds[o.VolID] = o.Kind
	}
	want := map[string]string{
		"nas_backup_10g:backup/vzdump-qemu-100-2026_09_13-01_00_10.vma.zst": "backup",
		"nas_vm_storage:102/vm-102-disk-0.raw":                              "detached",
		"nas_vm_storage:118/vm-118-disk-0.raw":                              "disk",
	}
	if len(kinds) != len(want) {
		t.Fatalf("orphans = %v, want %v", kinds, want)
	}
	for k, v := range want {
		if kinds[k] != v {
			t.Errorf("orphan %s = %q, want %q", k, kinds[k], v)
		}
	}
	if snap.Orphans[0].VolID != "nas_vm_storage:118/vm-118-disk-0.raw" {
		t.Errorf("orphans are not largest first: %v", snap.Orphans[0].VolID)
	}
}

// The node's certificate is verified against the cluster CA it was given -- and
// only that CA: another one, even a valid one, is refused.
func TestTheNodeCertificateIsVerifiedAgainstTheClusterCA(t *testing.T) {
	s, st, _, _ := setup(t)
	// httptest servers all share one built-in certificate, so make a real
	// stranger: a freshly generated CA.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Some Other CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	set := s.LoadSettings(context.Background())
	set.CACert = certPEM(der)
	raw, _ := json.Marshal(set)
	st.settings[SettingKey] = raw
	err = s.Sync(context.Background())
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("a certificate from another CA: err = %v", err)
	}
	if _, err := newClient("https://vhost:8006", "a@pve!b", "x", "not pem", time.Second); err == nil {
		t.Fatal("a CA that is not PEM was accepted")
	}
}

// "Unreachable" is not "no VMs": a failed sync keeps the last inventory, marked.
func TestAFailedSyncKeepsTheLastInventoryAndDatesTheFailure(t *testing.T) {
	s, _, f, _ := setup(t)
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.fail = true
	t1 := f.now.Add(10 * time.Minute)
	s.now = func() time.Time { return t1 }
	if err := s.Sync(context.Background()); err == nil {
		t.Fatal("a failed sync reported success")
	}
	s.now = func() time.Time { return t1.Add(time.Hour) }
	_ = s.Sync(context.Background())
	snap := s.LoadSnapshot(context.Background())
	if len(snap.Guests) != 5 || snap.Error == "" || snap.ErrorSince == nil || !snap.ErrorSince.Equal(t1) {
		t.Fatalf("after failing: guests=%d err=%q since=%v", len(snap.Guests), snap.Error, snap.ErrorSince)
	}
	f.fail = false
	if err := s.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if snap = s.LoadSnapshot(context.Background()); snap.Error != "" || snap.ErrorSince != nil {
		t.Fatalf("recovery did not clear the error: %+v", snap)
	}
}

func TestTheTokenSecretIsSealedAndWriteOnly(t *testing.T) {
	s, st, _, srv := setup(t)
	raw := string(st.settings[SettingKey])
	if strings.Contains(raw, "s3cret") {
		t.Fatalf("the secret is stored in the clear: %s", raw)
	}
	set := s.LoadSettings(context.Background())
	if set.TokenSecret != "" || set.SecretEnc == "" {
		t.Fatalf("loaded settings = %+v", set)
	}
	if plain, err := secretbox.Open(sealer, set.SecretEnc); err != nil || string(plain) != "s3cret" {
		t.Fatalf("sealed secret does not open: %v", err)
	}
	// Editing without re-entering the secret keeps it.
	if _, err := s.SaveSettings(context.Background(), Settings{Enabled: true, APIURL: srv.URL,
		TokenID: "provenance@pve!audit", CACert: set.CACert}); err != nil {
		t.Fatal(err)
	}
	if s.LoadSettings(context.Background()).SecretEnc != set.SecretEnc {
		t.Fatal("an edit without a secret replaced the stored one")
	}
	if _, err := s.SaveSettings(context.Background(), Settings{Enabled: true, APIURL: "http://vhost:8006",
		TokenID: "provenance@pve!audit"}); err == nil {
		t.Fatal("a plain-HTTP API URL was accepted")
	}
}

func TestARefusedTokenSaysSo(t *testing.T) {
	s, _, _, srv := setup(t)
	set := s.LoadSettings(context.Background())
	if _, err := s.SaveSettings(context.Background(), Settings{Enabled: true, APIURL: srv.URL,
		TokenID: "provenance@pve!audit", TokenSecret: "wrong", CACert: set.CACert}); err != nil {
		t.Fatal(err)
	}
	if err := s.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "refused (401)") {
		t.Fatalf("err = %v", err)
	}
}

func TestBackupIntervalReadsTheSchedule(t *testing.T) {
	for sched, want := range map[string]time.Duration{
		"sun 01:00": 7 * 24 * time.Hour, "01:00": 24 * time.Hour, "*-*-* 02:30": 24 * time.Hour,
		"mon..fri 22:00": 24 * time.Hour, "mon,wed,fri 03:00": 24 * time.Hour, "sat 23:00": 7 * 24 * time.Hour,
	} {
		if got := BackupInterval(sched); got != want {
			t.Errorf("%q: %s, want %s", sched, got, want)
		}
	}
	if jobFor(5, "vhost", []apiBackupJob{{All: float64(1), Exclude: "5", Schedule: "x"}}) != "" {
		t.Error("an excluded guest was covered")
	}
	if jobFor(5, "vhost", []apiBackupJob{{VMID: "4,5", Schedule: "x", Enabled: "0"}}) != "" {
		t.Error("a disabled job covered a guest")
	}
	if jobFor(5, "vhost", []apiBackupJob{{VMID: "4,5", Schedule: "daily"}}) != "daily" {
		t.Error("a listed guest was not covered")
	}
	_ = fmt.Sprint()
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
