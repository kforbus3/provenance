// Package proxmox reads a Proxmox VE cluster: which VMs and containers it runs,
// how full their filesystems are, when each was last backed up, and which disks
// and backups no longer belong to anything.
//
// Every VM in this estate runs on one hypervisor, and some of them can never be
// enrolled as Provenance hosts -- Home Assistant OS has no shell to SSH into, an
// appliance image no package manager. Their disks filled with nothing watching:
// Home Assistant's data disk ran out and only Home Assistant said so. The guest
// agent answers "how full is each filesystem" for any VM that runs it, through
// the hypervisor, with no access to the guest at all.
//
// Read-only on purpose, with a token holding the PVEAuditor role: the inventory
// and the alerts are what was missing. Changing VMs from here (growing a disk)
// would be a different trust decision and is not made by this package.
package proxmox

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/models"
	"github.com/kforbus3/provenance/backend/internal/secretbox"
)

// SettingKey stores Settings; SnapshotKey the last collected Snapshot.
const (
	SettingKey  = "proxmox"
	SnapshotKey = "proxmox_snapshot"
)

// Settings is the connection. The token secret is write-only from the API and
// stored sealed (SecretEnc), like the SMTP password.
type Settings struct {
	Enabled     bool   `json:"enabled"`
	APIURL      string `json:"apiUrl"`
	TokenID     string `json:"tokenId"`
	TokenSecret string `json:"tokenSecret,omitempty"` // input only
	SecretEnc   string `json:"secretEnc,omitempty"`
	// CACert is the cluster CA the node's certificate is issued by
	// (/etc/pve/pve-root-ca.pem), PEM. Empty uses the system roots.
	CACert string `json:"caCert,omitempty"`
}

// Filesystem is one mounted filesystem the guest agent reported.
type Filesystem struct {
	Mount string `json:"mount"`
	Type  string `json:"type"`
	Total int64  `json:"total"`
	Used  int64  `json:"used"`
}

// FreePct is how much of the filesystem is free.
func (f Filesystem) FreePct() float64 {
	if f.Total <= 0 {
		return 100
	}
	return 100 * float64(f.Total-f.Used) / float64(f.Total)
}

// Guest is one VM or container.
type Guest struct {
	VMID     int    `json:"vmid"`
	Node     string `json:"node"`
	Name     string `json:"name"`
	Type     string `json:"type"` // qemu | lxc
	Status   string `json:"status"`
	Template bool   `json:"template,omitempty"`
	MaxDisk  int64  `json:"maxDisk,omitempty"`
	MaxMem   int64  `json:"maxMem,omitempty"`
	Uptime   int64  `json:"uptime,omitempty"`
	// HostID/Hostname: the Provenance host this guest is, matched by address
	// (from the guest agent) or, failing that, by name.
	HostID   *uuid.UUID `json:"hostId,omitempty"`
	Hostname string     `json:"hostname,omitempty"`
	MatchBy  string     `json:"matchBy,omitempty"` // address | name
	// Agent: the guest agent answered. AgentError says why not, when it did not.
	Agent       bool         `json:"agent"`
	AgentError  string       `json:"agentError,omitempty"`
	Filesystems []Filesystem `json:"filesystems,omitempty"`
	IPs         []string     `json:"ips,omitempty"`
	// Backups found on backup storage, newest first by LastBackupAt.
	LastBackupAt *time.Time `json:"lastBackupAt,omitempty"`
	Backups      int        `json:"backups"`
	BackupBytes  int64      `json:"backupBytes,omitempty"`
	// BackupJob is the schedule of a backup job that covers this guest; empty
	// when none does.
	BackupJob string `json:"backupJob,omitempty"`
	// BackupFailedAt/BackupError: the newest failed backup, when it is newer than
	// the last successful one.
	BackupFailedAt *time.Time `json:"backupFailedAt,omitempty"`
	BackupError    string     `json:"backupError,omitempty"`
}

// TightestFS is the guest's fullest real filesystem, or nil.
func (g Guest) TightestFS() *Filesystem {
	var best *Filesystem
	for i := range g.Filesystems {
		f := &g.Filesystems[i]
		if best == nil || f.FreePct() < best.FreePct() {
			best = f
		}
	}
	return best
}

// Orphan is a disk or backup that no guest owns any more.
type Orphan struct {
	Kind    string     `json:"kind"` // disk | detached | backup
	Storage string     `json:"storage"`
	VolID   string     `json:"volid"`
	VMID    int        `json:"vmid,omitempty"`
	Size    int64      `json:"size"`
	Created *time.Time `json:"created,omitempty"`
	Note    string     `json:"note"`
}

// Snapshot is one collection.
type Snapshot struct {
	SyncedAt   *time.Time `json:"syncedAt,omitempty"`
	Error      string     `json:"error,omitempty"`
	ErrorSince *time.Time `json:"errorSince,omitempty"`
	Version    string     `json:"version,omitempty"`
	Nodes      []string   `json:"nodes,omitempty"`
	Guests     []Guest    `json:"guests"`
	Orphans    []Orphan   `json:"orphans"`
	// What the token could see (see backups.go). BackupHistory: the backup jobs'
	// task logs were read, so a guest with no LastBackupAt really has none in
	// them. ArchivesVisible / DisksVisible: archives and disk volumes could be
	// listed, so their counts and the orphans are complete.
	BackupHistory   bool `json:"backupHistory"`
	ArchivesVisible bool `json:"archivesVisible"`
	DisksVisible    bool `json:"disksVisible"`
}

// Store is the part of store.Store the syncer uses.
type Store interface {
	GetSetting(ctx context.Context, key string) (json.RawMessage, error)
	SetSetting(ctx context.Context, key string, value any) error
	AllHosts(ctx context.Context) ([]models.Host, error)
}

// Syncer collects snapshots.
type Syncer struct {
	store  Store
	sealer []byte // the passphrase secrets are sealed with
	log    *slog.Logger
	now    func() time.Time
	dial   func(s Settings, secret string) (*client, error)

	mu      sync.Mutex
	running bool
}

// New builds a syncer; sealer is the passphrase stored secrets are sealed with.
func New(st Store, sealer []byte, log *slog.Logger) *Syncer {
	return &Syncer{store: st, sealer: sealer, log: log, now: time.Now,
		dial: func(s Settings, secret string) (*client, error) {
			return newClient(s.APIURL, s.TokenID, secret, s.CACert, 30*time.Second)
		}}
}

// LoadSettings returns the stored connection (secret still sealed).
func (s *Syncer) LoadSettings(ctx context.Context) Settings {
	var st Settings
	if raw, err := s.store.GetSetting(ctx, SettingKey); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &st)
	}
	st.TokenSecret = ""
	return st
}

// SaveSettings stores a connection. A new TokenSecret is sealed; an empty one
// keeps the stored secret, so editing the URL does not mean re-entering it.
func (s *Syncer) SaveSettings(ctx context.Context, in Settings) (Settings, error) {
	cur := s.LoadSettings(ctx)
	if in.TokenSecret != "" {
		enc, err := secretbox.Seal(s.sealer, []byte(in.TokenSecret))
		if err != nil {
			return Settings{}, err
		}
		in.SecretEnc = enc
	} else {
		in.SecretEnc = cur.SecretEnc
	}
	in.TokenSecret = ""
	in.CACert = strings.TrimSpace(in.CACert)
	if in.Enabled {
		if _, err := newClient(in.APIURL, in.TokenID, "x", in.CACert, time.Second); err != nil {
			return Settings{}, err
		}
		if in.SecretEnc == "" {
			return Settings{}, fmt.Errorf("enter the API token secret")
		}
	}
	return in, s.store.SetSetting(ctx, SettingKey, in)
}

// LoadSnapshot returns the last collection.
func (s *Syncer) LoadSnapshot(ctx context.Context) Snapshot {
	snap := Snapshot{Guests: []Guest{}, Orphans: []Orphan{}}
	if raw, err := s.store.GetSetting(ctx, SnapshotKey); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &snap)
	}
	return snap
}

// Running reports whether a sync is in progress.
func (s *Syncer) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// Sync collects a snapshot and stores it. A failure keeps the last good guest
// list (marked with the error and since when) rather than replacing it with
// nothing: "unreachable" is not "no VMs".
func (s *Syncer) Sync(ctx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.running = false; s.mu.Unlock() }()

	set := s.LoadSettings(ctx)
	if !set.Enabled {
		return nil
	}
	prev := s.LoadSnapshot(ctx)
	snap, err := s.collect(ctx, set)
	now := s.now()
	if err != nil {
		prev.Error = err.Error()
		if prev.ErrorSince == nil {
			prev.ErrorSince = &now
		}
		if serr := s.store.SetSetting(ctx, SnapshotKey, prev); serr != nil {
			s.log.Warn("proxmox: recording a failed sync", "err", serr)
		}
		return err
	}
	snap.SyncedAt = &now
	return s.store.SetSetting(ctx, SnapshotKey, snap)
}

// Run syncs every ten minutes on the leader, recording each pass.
func (s *Syncer) Run(ctx context.Context, leader func() bool, record func(error)) {
	pass := func() {
		if leader != nil && !leader() {
			return
		}
		if !s.LoadSettings(ctx).Enabled {
			return
		}
		err := s.Sync(ctx)
		if err != nil {
			s.log.Warn("proxmox sync", "err", err)
		}
		if record != nil {
			record(err)
		}
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(2 * time.Minute):
		pass()
	}
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pass()
		}
	}
}

// --- collection ------------------------------------------------------------

type apiResource struct {
	VMID     int     `json:"vmid"`
	Node     string  `json:"node"`
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Status   string  `json:"status"`
	Template int     `json:"template"`
	MaxDisk  int64   `json:"maxdisk"`
	Disk     int64   `json:"disk"`
	MaxMem   int64   `json:"maxmem"`
	Uptime   int64   `json:"uptime"`
	CPU      float64 `json:"cpu"`
}

type apiFS struct {
	Mountpoint string `json:"mountpoint"`
	Type       string `json:"type"`
	Total      int64  `json:"total-bytes"`
	Used       int64  `json:"used-bytes"`
}

type apiIface struct {
	Name string `json:"name"`
	IPs  []struct {
		Addr string `json:"ip-address"`
	} `json:"ip-addresses"`
}

type apiStorage struct {
	Storage string `json:"storage"`
	Content string `json:"content"`
	Shared  int    `json:"shared"`
	Type    string `json:"type"`
}

type apiContent struct {
	VolID  string `json:"volid"`
	VMID   any    `json:"vmid"` // a number, or a string on some storage types
	Size   int64  `json:"size"`
	Ctime  int64  `json:"ctime"`
	Format string `json:"format"`
}

type apiBackupJob struct {
	ID       string `json:"id"`
	Enabled  any    `json:"enabled"`
	All      any    `json:"all"`
	VMID     string `json:"vmid"`
	Exclude  string `json:"exclude"`
	Schedule string `json:"schedule"`
	Node     string `json:"node"`
	Storage  string `json:"storage"`
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x == "1" || strings.EqualFold(x, "true")
	}
	return false
}

func vmidOf(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(x)
		return n
	}
	return 0
}

// minFSBytes is the smallest filesystem worth watching.
const minFSBytes = 256 << 20

// skipFS are filesystems that cannot fill in a way that matters, or are
// read-only images: tmpfs, overlays, and the squashfs/erofs a read-only root is.
var skipFS = map[string]bool{"tmpfs": true, "devtmpfs": true, "squashfs": true, "erofs": true,
	"iso9660": true, "overlay": true, "ramfs": true, "nsfs": true, "autofs": true}

func (s *Syncer) collect(ctx context.Context, set Settings) (Snapshot, error) {
	snap := Snapshot{Guests: []Guest{}, Orphans: []Orphan{}}
	secret, err := secretbox.Open(s.sealer, set.SecretEnc)
	if err != nil {
		return snap, fmt.Errorf("the stored API token secret cannot be read: %w", err)
	}
	c, err := s.dial(set, string(secret))
	if err != nil {
		return snap, err
	}
	var ver struct {
		Version string `json:"version"`
	}
	if err := c.get(ctx, "/version", &ver); err != nil {
		return snap, err
	}
	snap.Version = ver.Version

	var res []apiResource
	if err := c.get(ctx, "/cluster/resources?type=vm", &res); err != nil {
		return snap, err
	}
	var nodes []struct {
		Node   string `json:"node"`
		Status string `json:"status"`
	}
	if err := c.get(ctx, "/nodes", &nodes); err != nil {
		return snap, err
	}
	for _, n := range nodes {
		snap.Nodes = append(snap.Nodes, n.Node)
	}

	referenced := map[string]string{} // volid -> "" (attached) | "unusedN"
	guests := make([]Guest, 0, len(res))
	for _, r := range res {
		g := Guest{VMID: r.VMID, Node: r.Node, Name: r.Name, Type: r.Type, Status: r.Status,
			Template: r.Template == 1, MaxDisk: r.MaxDisk, MaxMem: r.MaxMem, Uptime: r.Uptime}
		// Which volumes this guest owns, from its configuration.
		var cfg map[string]any
		if err := c.get(ctx, fmt.Sprintf("/nodes/%s/%s/%d/config", r.Node, r.Type, r.VMID), &cfg); err != nil {
			return snap, err
		}
		for k, v := range cfg {
			if vol, how := volumeOf(k, v); vol != "" {
				if how != "" || referenced[vol] == "" {
					referenced[vol] = how
				}
			}
		}
		switch {
		case r.Type == "lxc" && r.MaxDisk > 0:
			// A container's root filesystem is reported by the host directly.
			g.Agent = true
			g.Filesystems = []Filesystem{{Mount: "/", Type: "rootfs", Total: r.MaxDisk, Used: r.Disk}}
		case r.Type == "qemu" && r.Status == "running" && truthy(firstAgent(cfg["agent"])):
			var fs struct {
				Result []apiFS `json:"result"`
			}
			if err := c.get(ctx, fmt.Sprintf("/nodes/%s/qemu/%d/agent/get-fsinfo", r.Node, r.VMID), &fs); err != nil {
				g.AgentError = shortErr(err)
				break
			}
			g.Agent = true
			for _, f := range fs.Result {
				if skipFS[f.Type] || f.Total <= 0 || f.Mountpoint == "" {
					continue
				}
				// EFI and boot partitions, a zram /tmp, an appliance's overlay
				// partition: small, fixed-purpose, and not where a disk fills in a
				// way anyone needs telling about. Home Assistant OS mounts its boot
				// partition at /mnt/boot, so this goes by size, not by path.
				if f.Total < minFSBytes {
					continue
				}
				g.Filesystems = append(g.Filesystems, Filesystem{Mount: f.Mountpoint, Type: f.Type, Total: f.Total, Used: f.Used})
			}
			var nets struct {
				Result []apiIface `json:"result"`
			}
			if err := c.get(ctx, fmt.Sprintf("/nodes/%s/qemu/%d/agent/network-get-interfaces", r.Node, r.VMID), &nets); err == nil {
				for _, i := range nets.Result {
					for _, ip := range i.IPs {
						if a := net.ParseIP(ip.Addr); a != nil && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
							g.IPs = append(g.IPs, ip.Addr)
						}
					}
				}
			}
		case r.Type == "qemu" && r.Status == "running":
			g.AgentError = "the guest agent is not enabled for this VM"
		}
		guests = append(guests, g)
	}

	// Backups and loose disks, from every storage that holds them. A shared
	// storage is listed by every node; read it once.
	var storages []apiStorage
	if err := c.get(ctx, "/storage", &storages); err != nil {
		return snap, err
	}
	known := map[int]bool{}
	for _, g := range guests {
		known[g.VMID] = true
	}
	type bk struct {
		n     int
		bytes int64
		last  time.Time
	}
	backups := map[int]*bk{}
	node := ""
	if len(snap.Nodes) > 0 {
		node = snap.Nodes[0]
	}
	// Which listings this token is allowed to see. A listing it may not see
	// comes back empty rather than refused, so asking is the only way to tell
	// "none" from "not shown". Unknown counts as not shown.
	var backupStores, diskStores []string
	for _, st := range storages {
		for _, k := range strings.Split(st.Content, ",") {
			switch strings.TrimSpace(k) {
			case "backup":
				backupStores = append(backupStores, st.Storage)
			case "images", "rootdir":
				diskStores = append(diskStores, st.Storage)
			}
		}
	}
	var perms pvePerms
	if err := c.get(ctx, "/access/permissions", &perms); err == nil {
		snap.ArchivesVisible, snap.DisksVisible = visibility(perms, backupStores, diskStores)
	}
	for _, st := range storages {
		contents := strings.Split(st.Content, ",")
		has := func(k string) bool {
			for _, c := range contents {
				if strings.TrimSpace(c) == k {
					return true
				}
			}
			return false
		}
		if node == "" {
			break
		}
		if has("backup") && snap.ArchivesVisible {
			var items []apiContent
			if err := c.get(ctx, fmt.Sprintf("/nodes/%s/storage/%s/content?content=backup", node, st.Storage), &items); err != nil {
				return snap, err
			}
			for _, it := range items {
				id := vmidOf(it.VMID)
				created := time.Unix(it.Ctime, 0).UTC()
				if !known[id] {
					snap.Orphans = append(snap.Orphans, Orphan{Kind: "backup", Storage: st.Storage, VolID: it.VolID,
						VMID: id, Size: it.Size, Created: &created,
						Note: fmt.Sprintf("a backup of VM %d, which no longer exists; retention never prunes it", id)})
					continue
				}
				b := backups[id]
				if b == nil {
					b = &bk{}
					backups[id] = b
				}
				b.n++
				b.bytes += it.Size
				if created.After(b.last) {
					b.last = created
				}
			}
		}
		if (has("images") || has("rootdir")) && snap.DisksVisible {
			var items []apiContent
			if err := c.get(ctx, fmt.Sprintf("/nodes/%s/storage/%s/content?content=images", node, st.Storage), &items); err != nil {
				return snap, err
			}
			for _, it := range items {
				how, ok := referenced[it.VolID]
				if ok && how == "" {
					continue
				}
				created := time.Unix(it.Ctime, 0).UTC()
				o := Orphan{Kind: "disk", Storage: st.Storage, VolID: it.VolID, VMID: vmidOf(it.VMID), Size: it.Size, Created: &created}
				switch {
				case ok:
					o.Kind, o.Note = "detached", "detached from its VM ("+how+") but still taking space"
				case !known[o.VMID]:
					o.Note = fmt.Sprintf("belongs to VM %d, which no longer exists", o.VMID)
				default:
					o.Note = fmt.Sprintf("on storage under VM %d's name but in none of its configuration", o.VMID)
				}
				snap.Orphans = append(snap.Orphans, o)
			}
		}
	}

	var jobs []apiBackupJob
	if err := c.get(ctx, "/cluster/backup", &jobs); err != nil {
		return snap, err
	}
	want := map[int]bool{}
	for i := range guests {
		g := &guests[i]
		if b := backups[g.VMID]; b != nil {
			last := b.last
			g.LastBackupAt, g.Backups, g.BackupBytes = &last, b.n, b.bytes
		}
		g.BackupJob = jobFor(g.VMID, g.Node, jobs)
		if g.BackupJob != "" {
			want[g.VMID] = true
		}
	}
	// The task logs: readable with Sys.Audit, so this works for a read-only
	// token. A failure here leaves BackupHistory false rather than failing the
	// sync: the guests and disks are still worth showing.
	if node != "" {
		if hist, herr := readBackupHistory(ctx, c, node, want); herr == nil {
			snap.BackupHistory = true
			for i := range guests {
				g := &guests[i]
				if at, ok := hist.lastOK[g.VMID]; ok && (g.LastBackupAt == nil || at.After(*g.LastBackupAt)) {
					t := at
					g.LastBackupAt = &t
				}
				if f, ok := hist.lastFail[g.VMID]; ok && (g.LastBackupAt == nil || f.At.After(*g.LastBackupAt)) {
					t := f.At
					g.BackupFailedAt, g.BackupError = &t, f.Err
				}
			}
		}
	}

	hosts, err := s.store.AllHosts(ctx)
	if err != nil {
		return snap, err
	}
	matchHosts(guests, hosts)
	sort.Slice(guests, func(i, j int) bool { return guests[i].VMID < guests[j].VMID })
	sort.Slice(snap.Orphans, func(i, j int) bool { return snap.Orphans[i].Size > snap.Orphans[j].Size })
	snap.Guests = guests
	return snap, nil
}

func firstAgent(v any) any {
	// "agent" is "1", "0", or "enabled=1,fstrim_cloned_disks=1".
	s, ok := v.(string)
	if !ok {
		return v
	}
	first := strings.SplitN(s, ",", 2)[0]
	return strings.TrimPrefix(first, "enabled=")
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

var diskKey = regexp.MustCompile(`^(scsi|virtio|sata|ide|efidisk|tpmstate|rootfs|mp|unused)\d*$`)

// volumeOf returns the volume a configuration key refers to, and "unusedN" when
// the key marks it detached.
func volumeOf(key string, v any) (vol, how string) {
	if !diskKey.MatchString(key) {
		return "", ""
	}
	s, ok := v.(string)
	if !ok {
		return "", ""
	}
	first := strings.SplitN(s, ",", 2)[0]
	if !strings.Contains(first, ":") || first == "none" || strings.HasPrefix(first, "/dev/") {
		return "", ""
	}
	if strings.HasPrefix(key, "unused") {
		return first, key
	}
	return first, ""
}

// jobFor returns the schedule of an enabled backup job covering vmid on node.
func jobFor(vmid int, node string, jobs []apiBackupJob) string {
	id := strconv.Itoa(vmid)
	inList := func(list string) bool {
		for _, x := range strings.Split(list, ",") {
			if strings.TrimSpace(x) == id {
				return true
			}
		}
		return false
	}
	for _, j := range jobs {
		if j.Enabled != nil && !truthy(j.Enabled) {
			continue
		}
		if j.Node != "" && j.Node != node {
			continue
		}
		if (truthy(j.All) && !inList(j.Exclude)) || inList(j.VMID) {
			return j.Schedule
		}
	}
	return ""
}

// BackupInterval estimates how often a schedule runs: weekly when it names a
// weekday, daily otherwise. Proxmox calendar events can say far more than that,
// and the estimate only needs to be right enough to call a backup overdue.
func BackupInterval(schedule string) time.Duration {
	s := strings.ToLower(schedule)
	for _, d := range []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"} {
		if strings.Contains(s, d) {
			if strings.Contains(s, "..") || strings.Count(s, ",") >= 2 {
				return 24 * time.Hour // mon..fri, or several days: at most a weekend apart
			}
			return 7 * 24 * time.Hour
		}
	}
	return 24 * time.Hour
}

// matchHosts links guests to Provenance hosts: by an address the guest agent
// reported, then by name. A host matched once is not matched again.
func matchHosts(guests []Guest, hosts []models.Host) {
	byAddr := map[string]*models.Host{}
	byName := map[string]*models.Host{}
	for i := range hosts {
		h := &hosts[i]
		for _, a := range []string{h.Address, h.WGAddress} {
			if a != "" {
				byAddr[a] = h
			}
		}
		if h.Metrics != nil && h.Metrics.PrimaryIP != "" {
			byAddr[h.Metrics.PrimaryIP] = h
		}
		byName[shortName(h.Hostname)] = h
	}
	used := map[uuid.UUID]bool{}
	link := func(g *Guest, h *models.Host, by string) {
		id := h.ID
		g.HostID, g.Hostname, g.MatchBy = &id, h.Hostname, by
		used[h.ID] = true
	}
	for i := range guests {
		g := &guests[i]
		for _, ip := range g.IPs {
			if h := byAddr[ip]; h != nil && !used[h.ID] {
				link(g, h, "address")
				break
			}
		}
	}
	for i := range guests {
		g := &guests[i]
		if g.HostID != nil {
			continue
		}
		if h := byName[shortName(g.Name)]; h != nil && !used[h.ID] {
			link(g, h, "name")
		}
	}
}

func shortName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	if i := strings.IndexByte(n, '.'); i > 0 {
		n = n[:i]
	}
	return n
}
