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

// fakePVE serves the API paths the syncer reads, shaped like hypervisor's real
// responses (PVE 9.3, 2026-12-09) -- including the agent's {"result": …} inside
// the API's {"data": …}.
type fakePVE struct {
	mu       sync.Mutex
	fail     bool
	authSeen string
	now      time.Time
	// readOnly answers as Proxmox answers a PVEAuditor token: archive and disk
	// listings come back empty (check_volume_access filters them; it does not
	// refuse), and /access/permissions holds the audit privileges only. Off, the
	// token also has Datastore.AllocateSpace, VM.Backup and VM.Config.Disk.
	readOnly bool
	// noTasks makes the task list fail, as for a token without Sys.Audit.
	noTasks bool
}

const (
	upidNewest  = "UPID:hypervisor:0023E023:00F20B15:6B14F9E9:vzdump::root@pam:"
	upidOlder   = "UPID:hypervisor:0024FA61:00F1D2B0:6B0BBF64:vzdump::root@pam:"
	upidRunning = "UPID:hypervisor:00250000:00F30000:6B1E0000:vzdump::root@pam:"
)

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
		return []any{map[string]any{"node": "hypervisor", "status": "online"}}, true
	case "/cluster/resources?type=vm":
		return []any{
			map[string]any{"vmid": 109, "node": "hypervisor", "name": "HomeAssistant", "type": "qemu", "status": "running", "maxdisk": 0, "template": 0},
			map[string]any{"vmid": 124, "node": "hypervisor", "name": "devbox", "type": "qemu", "status": "running", "maxdisk": 171798691840},
			map[string]any{"vmid": 107, "node": "hypervisor", "name": "Docker", "type": "qemu", "status": "running"},
			map[string]any{"vmid": 102, "node": "hypervisor", "name": "DebianDesktop", "type": "qemu", "status": "stopped"},
			map[string]any{"vmid": 130, "node": "hypervisor", "name": "pihole", "type": "lxc", "status": "running", "maxdisk": 8 << 30, "disk": 7900 << 20},
		}, true
	case "/nodes/hypervisor/qemu/109/config":
		return map[string]any{"agent": "1", "efidisk0": "nas_vm_storage:109/vm-109-disk-1.raw,efitype=4m,size=528K",
			"ide2": "none,media=cdrom", "scsi0": "nas_vm_storage:109/vm-109-disk-2.raw,size=32G", "name": "HomeAssistant"}, true
	case "/nodes/hypervisor/qemu/124/config":
		return map[string]any{"agent": "enabled=1,fstrim_cloned_disks=1", "ide2": "nas_vm_storage:124/vm-124-cloudinit.qcow2,media=cdrom",
			"scsi0": "nas_vm_storage:124/vm-124-disk-0.raw,size=160G"}, true
	case "/nodes/hypervisor/qemu/107/config":
		return map[string]any{"agent": "0", "scsi0": "nas_vm_storage:107/vm-107-disk-0.raw,size=500G"}, true
	case "/nodes/hypervisor/qemu/102/config":
		return map[string]any{"agent": "1", "scsi0": "nas_vm_storage:102/vm-102-disk-1.raw,size=80G",
			"unused0": "nas_vm_storage:102/vm-102-disk-0.raw"}, true
	case "/nodes/hypervisor/lxc/130/config":
		return map[string]any{"rootfs": "local-zfs:subvol-130-disk-0,size=8G"}, true
	case "/nodes/hypervisor/qemu/109/agent/get-fsinfo":
		return map[string]any{"result": []any{
			map[string]any{"mountpoint": "/tmp", "name": "zram2", "type": "ext4", "total-bytes": 14540800, "used-bytes": 81920},
			map[string]any{"mountpoint": "/mnt/data", "name": "sda8", "type": "ext4", "total-bytes": 31675576320, "used-bytes": 30400000000},
			map[string]any{"mountpoint": "/mnt/boot", "name": "sda1", "type": "vfat", "total-bytes": 33470464, "used-bytes": 759808},
			map[string]any{"mountpoint": "/", "name": "sda3", "type": "erofs", "total-bytes": 231186432, "used-bytes": 231186432},
		}}, true
	case "/nodes/hypervisor/qemu/109/agent/network-get-interfaces":
		return map[string]any{"result": []any{
			map[string]any{"name": "lo", "ip-addresses": []any{map[string]any{"ip-address": "127.0.0.1"}}},
			map[string]any{"name": "enp0s18", "ip-addresses": []any{map[string]any{"ip-address": "10.10.0.50"},
				map[string]any{"ip-address": "fe80::1"}}},
		}}, true
	case "/nodes/hypervisor/qemu/124/agent/get-fsinfo":
		return map[string]any{"result": []any{
			map[string]any{"mountpoint": "/boot/efi", "type": "vfat", "total-bytes": 129718272, "used-bytes": 9322496},
			map[string]any{"mountpoint": "/", "type": "ext4", "total-bytes": 161967939584, "used-bytes": 108074844160},
		}}, true
	case "/nodes/hypervisor/qemu/124/agent/network-get-interfaces":
		return map[string]any{"result": []any{
			map[string]any{"name": "eth0", "ip-addresses": []any{map[string]any{"ip-address": "10.10.0.241"}}},
			map[string]any{"name": "wgfleet", "ip-addresses": []any{map[string]any{"ip-address": "10.100.0.2"}}},
		}}, true
	case "/access/permissions":
		privs := map[string]any{"Datastore.Audit": 1, "Sys.Audit": 1, "VM.Audit": 1, "VM.GuestAgent.Audit": 1, "Pool.Audit": 1}
		if !f.readOnly {
			privs["Datastore.AllocateSpace"], privs["VM.Backup"], privs["VM.Config.Disk"] = 1, 1, 1
		}
		return map[string]any{"/": privs}, true
	case "/nodes/hypervisor/time":
		return map[string]any{"timezone": "America/New_York", "time": f.now.Unix(), "localtime": f.now.Unix() - 5*3600}, true
	case "/nodes/hypervisor/tasks?typefilter=vzdump&source=all&limit=60":
		if f.noTasks {
			return nil, false
		}
		return []any{
			map[string]any{"upid": upidRunning, "type": "vzdump", "status": "", "starttime": day(0), "endtime": 0},
			map[string]any{"upid": upidNewest, "type": "vzdump", "status": "job errors", "starttime": day(3) - 3600, "endtime": day(3)},
			map[string]any{"upid": upidOlder, "type": "vzdump", "status": "OK", "starttime": day(10) - 3600, "endtime": day(10)},
		}, true
	case "/nodes/hypervisor/tasks/" + upidNewest + "/log?limit=100000":
		return logLines(
			"INFO: starting new backup job: vzdump --all 1 --exclude 107 --mode snapshot --storage nas_backup_10g",
			"INFO: Starting Backup of VM 109 (qemu)",
			"INFO: Backup started at 2026-12-06 01:00:09",
			"INFO: Finished Backup of VM 109 (00:05:49)",
			"INFO: Backup finished at 2026-12-06 01:05:58",
			"INFO: Starting Backup of VM 124 (qemu)",
			"INFO: Backup started at 2026-12-06 01:05:58",
			"ERROR: Backup of VM 124 failed - vma_queue_write: write error - No space left on device",
			"INFO: Failed at 2026-12-06 01:07:12",
			"INFO: Backup job finished with errors",
		), true
	case "/nodes/hypervisor/tasks/" + upidOlder + "/log?limit=100000":
		return logLines(
			"INFO: Starting Backup of VM 109 (qemu)",
			"INFO: Finished Backup of VM 109 (00:05:30)",
			"INFO: Backup finished at 2026-11-29 01:05:40",
			"INFO: Starting Backup of VM 124 (qemu)",
			"INFO: Finished Backup of VM 124 (00:19:51)",
			"INFO: Backup finished at 2026-11-29 01:20:00",
			"INFO: Backup job finished successfully",
		), true
	case "/storage":
		return []any{
			map[string]any{"storage": "nas_backup_10g", "content": "backup", "shared": 1, "type": "nfs"},
			map[string]any{"storage": "nas_vm_storage", "content": "images", "shared": 1, "type": "nfs"},
			map[string]any{"storage": "nas_iso_10g", "content": "iso", "shared": 1, "type": "nfs"},
		}, true
	case "/nodes/hypervisor/storage/nas_backup_10g/content?content=backup":
		if f.readOnly {
			return []any{}, true
		}
		return []any{
			map[string]any{"volid": "nas_backup_10g:backup/vzdump-qemu-100-2026_09_13-01_00_10.vma.zst", "vmid": 100, "size": 1585773174, "ctime": day(87)},
			map[string]any{"volid": "nas_backup_10g:backup/vzdump-qemu-109-2026_11_29-01_00_04.vma.zst", "vmid": 109, "size": 7 << 30, "ctime": day(10)},
			map[string]any{"volid": "nas_backup_10g:backup/vzdump-qemu-109-2026_12_06-01_00_09.vma.zst", "vmid": 109, "size": 7 << 30, "ctime": day(3)},
			map[string]any{"volid": "nas_backup_10g:backup/vzdump-qemu-124-2026_11_22-01_00_09.vma.zst", "vmid": "124", "size": 20 << 30, "ctime": day(17)},
		}, true
	case "/nodes/hypervisor/storage/nas_vm_storage/content?content=images":
		if f.readOnly {
			return []any{}, true
		}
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

func logLines(lines ...string) []any {
	out := make([]any, len(lines))
	for i, l := range lines {
		out[i] = map[string]any{"n": i + 1, "t": l}
	}
	return out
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
		{ID: uuid.New(), Hostname: "devbox", Address: "10.10.0.241"},
		{ID: uuid.New(), Hostname: "docker.example.com", Address: "10.10.0.132"},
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
	if ha.HostID != nil || strings.Join(ha.IPs, ",") != "10.10.0.50" {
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
	if dk := guest(snap, 107); dk.Hostname != "docker.example.com" || dk.MatchBy != "name" || dk.Agent ||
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
	if _, err := newClient("https://hypervisor:8006", "a@pve!b", "x", "not pem", time.Second); err == nil {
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
	if _, err := s.SaveSettings(context.Background(), Settings{Enabled: true, APIURL: "http://hypervisor:8006",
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
	if jobFor(5, "hypervisor", []apiBackupJob{{All: float64(1), Exclude: "5", Schedule: "x"}}) != "" {
		t.Error("an excluded guest was covered")
	}
	if jobFor(5, "hypervisor", []apiBackupJob{{VMID: "4,5", Schedule: "x", Enabled: "0"}}) != "" {
		t.Error("a disabled job covered a guest")
	}
	if jobFor(5, "hypervisor", []apiBackupJob{{VMID: "4,5", Schedule: "daily"}}) != "daily" {
		t.Error("a listed guest was not covered")
	}
	_ = fmt.Sprint()
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// A read-only token: Proxmox shows it no archives and no disk volumes, and says
// so through an empty list, not a refusal. Last backups come from the backup
// jobs' task logs instead, a failure newer than the last success is reported,
// and the snapshot says the archives and orphans could not be seen -- where it
// used to read every VM as "never backed up".
func TestAReadOnlyTokenReadsBackupsFromTheTaskLogs(t *testing.T) {
	s, _, f, _ := setup(t)
	f.readOnly = true
	if err := s.Sync(context.Background()); err != nil {
		t.Fatalf("sync: %v", err)
	}
	snap := s.LoadSnapshot(context.Background())
	if !snap.BackupHistory || snap.ArchivesVisible || snap.DisksVisible {
		t.Fatalf("visibility: history=%v archives=%v disks=%v", snap.BackupHistory, snap.ArchivesVisible, snap.DisksVisible)
	}
	if len(snap.Orphans) != 0 {
		t.Fatalf("orphans listed from listings the token cannot see: %v", snap.Orphans)
	}
	ha := guest(snap, 109)
	// 01:05:58 in America/New_York (EST, UTC-5) on Dec 6.
	if want := time.Date(2026, 12, 6, 6, 5, 58, 0, time.UTC); ha.LastBackupAt == nil || !ha.LastBackupAt.Equal(want) {
		t.Fatalf("HA last backup = %v, want %v (from the newest task log, in the node's time zone)", ha.LastBackupAt, want)
	}
	if ha.BackupFailedAt != nil {
		t.Errorf("HA has no failure newer than its last success: %v", ha.BackupFailedAt)
	}
	dev := guest(snap, 124)
	if want := time.Date(2026, 11, 29, 6, 20, 0, 0, time.UTC); dev.LastBackupAt == nil || !dev.LastBackupAt.Equal(want) {
		t.Fatalf("devbox last backup = %v, want %v (the older run; the newest failed)", dev.LastBackupAt, want)
	}
	if dev.BackupFailedAt == nil || !strings.Contains(dev.BackupError, "No space left on device") {
		t.Fatalf("devbox failure = %v %q", dev.BackupFailedAt, dev.BackupError)
	}
	if dt := guest(snap, 102); dt.LastBackupAt != nil || dt.BackupJob == "" {
		t.Fatalf("a covered VM in no task log has no backup: %+v", dt)
	}
}

// Without Sys.Audit the task list is refused: the sync still succeeds, and the
// snapshot says backup history is unknown rather than empty.
func TestBackupHistoryUnknownWhenTheTaskListIsRefused(t *testing.T) {
	s, _, f, _ := setup(t)
	f.readOnly, f.noTasks = true, true
	if err := s.Sync(context.Background()); err != nil {
		t.Fatalf("sync: %v", err)
	}
	snap := s.LoadSnapshot(context.Background())
	if snap.Error != "" || snap.BackupHistory || snap.ArchivesVisible {
		t.Fatalf("snapshot = error %q history %v archives %v", snap.Error, snap.BackupHistory, snap.ArchivesVisible)
	}
	if g := guest(snap, 109); g.LastBackupAt != nil {
		t.Fatalf("a last backup from nowhere: %v", g.LastBackupAt)
	}
}

func TestPermsInheritFromAncestors(t *testing.T) {
	p := pvePerms{"/": {"VM.Audit": 1.0}, "/storage/nas": {"Datastore.AllocateSpace": 1.0}}
	if !p.has("/vms/101", "VM.Audit") || !p.has("/storage/nas", "Datastore.AllocateSpace") {
		t.Error("inherited or direct privilege missed")
	}
	if p.has("/storage/other", "Datastore.AllocateSpace") || p.has("/vms", "VM.Backup") {
		t.Error("privilege granted where none is set")
	}
}
