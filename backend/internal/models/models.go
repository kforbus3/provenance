// Package models defines the core domain types shared across the application.
// Field tags map to JSON for API responses; the store layer scans DB rows into
// these structs.
package models

import (
	"encoding/json"
	"github.com/kforbus3/provenance/backend/internal/hosttrust"
	"strings"
	"time"

	"github.com/google/uuid"
)

// AssistantAction is one proposal in the assistant's propose→confirm→execute
// lifecycle. The assistant stages it; the user confirms; execution re-authorizes
// against the live principal. Also serves as the history of assistant actions.
type AssistantAction struct {
	ID         uuid.UUID       `json:"id"`
	UserID     uuid.UUID       `json:"userId"`
	Kind       string          `json:"kind"`
	Params     json.RawMessage `json:"params"`
	Preview    string          `json:"preview"`
	Risk       string          `json:"risk"` // safe | guarded | destructive
	Permission string          `json:"permission"`
	Status     string          `json:"status"` // proposed | pending_approval | executed | failed | cancelled | denied | expired
	Outcome    string          `json:"outcome,omitempty"`
	CreatedAt  time.Time       `json:"createdAt"`
	ExpiresAt  time.Time       `json:"expiresAt"`
	ExecutedAt *time.Time      `json:"executedAt,omitempty"`
	// Approval decision (set for guarded actions that went through pending_approval).
	Requester    string     `json:"requester,omitempty"` // proposer username, filled by joins where useful
	DecidedBy    *uuid.UUID `json:"decidedBy,omitempty"`
	DecidedAt    *time.Time `json:"decidedAt,omitempty"`
	DecisionNote string     `json:"decisionNote,omitempty"`
}

// VaultSecret is a stored credential's metadata. The secret material itself lives
// only in vault_secret_versions, encrypted; it is never carried on this struct.
type VaultSecret struct {
	ID           uuid.UUID `json:"id"`
	Name         string    `json:"name"`
	Folder       string    `json:"folder"`
	Type         string    `json:"type"` // password | ssh_key | api_key | generic
	Username     string    `json:"username"`
	Target       string    `json:"target"`
	Description  string    `json:"description"`
	AccessPolicy string    `json:"accessPolicy"` // open | checkout | approval
	Version      int       `json:"version"`
	CreatedBy    string    `json:"createdBy,omitempty"` // resolved username
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
	// Automatic rotation policy (password credentials only). 0 = disabled.
	RotationIntervalDays int        `json:"rotationIntervalDays"`
	LastRotatedAt        *time.Time `json:"lastRotatedAt,omitempty"`
	NextRotationAt       *time.Time `json:"nextRotationAt,omitempty"`
	// External-backed credential: when ExternalProvider is set, the secret material
	// lives in an external secrets manager and is fetched on demand (no local sealed
	// blob). ExternalRef is the manager-specific reference (e.g. "mount/path#field").
	ExternalProvider string `json:"externalProvider,omitempty"`
	ExternalRef      string `json:"externalRef,omitempty"`
	// Access is the requesting caller's effective access (view|use|manage), set on
	// list/get for the UI. Empty means access is via the Credential.Manage role.
	Access string `json:"access,omitempty"`
}

// Database is a registered database target that Provenance brokers SQL access to: it is
// reached through the jump host and authenticated with a vaulted credential, so the
// operator never sees the password and every query is audited.
type Database struct {
	ID             uuid.UUID  `json:"id"`
	Name           string     `json:"name"`
	Engine         string     `json:"engine"` // postgres
	Address        string     `json:"address"`
	Port           int        `json:"port"`
	DatabaseName   string     `json:"databaseName"`
	CredentialID   *uuid.UUID `json:"credentialId,omitempty"`
	CredentialName string     `json:"credentialName,omitempty"` // resolved for the UI
	Description    string     `json:"description"`
	CreatedBy      string     `json:"createdBy,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	UpdatedAt      time.Time  `json:"updatedAt"`
}

// VaultCheckout is a time-boxed check-out of a credential (optionally approved by a
// second person) that grants the requester reveal/inject access while active.
type VaultCheckout struct {
	ID          uuid.UUID  `json:"id"`
	SecretID    uuid.UUID  `json:"secretId"`
	SecretName  string     `json:"secretName,omitempty"` // resolved
	UserID      uuid.UUID  `json:"userId"`
	Username    string     `json:"username,omitempty"` // resolved requester
	Reason      string     `json:"reason,omitempty"`
	Status      string     `json:"status"` // pending | active | denied | expired | checked_in
	RequestedAt time.Time  `json:"requestedAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	DecidedBy   *uuid.UUID `json:"decidedBy,omitempty"`
	DecidedAt   *time.Time `json:"decidedAt,omitempty"`
	CheckedInAt *time.Time `json:"checkedInAt,omitempty"`
}

// VaultGrant delegates access to one secret to a user or group.
type VaultGrant struct {
	ID          uuid.UUID `json:"id"`
	SecretID    uuid.UUID `json:"secretId"`
	SubjectKind string    `json:"subjectKind"` // user | group
	SubjectID   uuid.UUID `json:"subjectId"`
	SubjectName string    `json:"subjectName,omitempty"` // resolved for the UI
	Access      string    `json:"access"`                // view | use | manage
	CreatedAt   time.Time `json:"createdAt"`
}

// Tenant is one isolated customer (or the provider itself) in multi-tenant mode.
type Tenant struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	Kind      string    `json:"kind"`   // provider | customer
	Status    string    `json:"status"` // active | suspended
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
	UserCount int       `json:"userCount"`
	HostCount int       `json:"hostCount"`
}

// User is an application account.
type User struct {
	ID            uuid.UUID  `json:"id"`
	TenantID      uuid.UUID  `json:"tenantId,omitempty"`
	Username      string     `json:"username"`
	Email         string     `json:"email,omitempty"`
	DisplayName   string     `json:"displayName"`
	IsSuperAdmin  bool       `json:"isSuperAdmin"`
	IsDisabled    bool       `json:"isDisabled"`
	EmailVerified bool       `json:"emailVerified"`
	MustChangePw  bool       `json:"mustChangePassword"`
	RequireMFA    bool       `json:"requireMfa"`
	AuthSource    string     `json:"authSource,omitempty"` // local | oidc | ldap | saml
	FailedLogins  int        `json:"-"`
	LockedUntil   *time.Time `json:"lockedUntil,omitempty"`
	LastLoginAt   *time.Time `json:"lastLoginAt,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`

	// Populated by aggregate queries.
	Roles  []string `json:"roles,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// ServiceAccount is a non-human identity that authenticates via API tokens. It is
// a users row flagged is_service_account, carrying roles + group host-access like
// any user but with no password and no interactive login.
type ServiceAccount struct {
	ID          uuid.UUID  `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"displayName"`
	IsDisabled  bool       `json:"isDisabled"`
	CreatedAt   time.Time  `json:"createdAt"`
	Roles       []string   `json:"roles"`
	Groups      []string   `json:"groups"`
	TokenCount  int        `json:"tokenCount"`
	LastUsedAt  *time.Time `json:"lastUsedAt,omitempty"`
}

// APIToken is a hashed bearer credential belonging to a service account. The
// plaintext is returned only once, at creation, in the separate Secret field.
type APIToken struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
	Secret     string     `json:"secret,omitempty"` // full token, set only on creation
}

// ConsoleTokenNamePrefix marks the tokens the embedded Kubernetes console runs
// as, so they can be found again and revoked.
//
// A marker is needed because these are NOT like the tokens an operator asks for.
// A kubeconfig token is theirs to keep: it lives in a file on their laptop and
// should outlive any one sign-in. A console token is an artefact of a browser
// session that Provenance created on their behalf, and it has to die with that
// session -- otherwise signing out of Provenance on a shared machine leaves the
// next person at that browser with working cluster access.
//
// The marker lives here, in models, because the package that MINTS these tokens
// and the package that ends sessions must agree on it and neither can import the
// other.
const ConsoleTokenNamePrefix = "Headlamp console for "

// LogConsoleTokenNamePrefix is the same idea for the embedded log console: a
// token Provenance minted so somebody could open Dashboards without being asked
// for a password, which must die with their session for the same reason.
//
// A separate prefix rather than a shared one, because the two consoles are
// revoked in the same breath but read very differently in a token list -- and a
// name that says "Headlamp" for a log console is the kind of small lie that
// wastes an hour later.
const LogConsoleTokenNamePrefix = "Log console for " //nolint:gosec // G101: a display-name prefix, not a credential

// Role is a named collection of permissions.
type Role struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsBuiltin   bool      `json:"isBuiltin"`
	CreatedAt   time.Time `json:"createdAt"`
	Permissions []string  `json:"permissions,omitempty"`
}

// Permission is a single capability key.
type Permission struct {
	Key         string `json:"key"`
	Description string `json:"description"`
}

// Group authorizes users to hosts via shared membership.
type Group struct {
	ID          uuid.UUID  `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	CreatedAt   time.Time  `json:"createdAt"`
	Rule        *GroupRule `json:"rule,omitempty"` // non-nil = dynamic (rule-managed) membership
	// HostCount is the number of hosts in the group. Only the group listing
	// computes it; a pointer so "not computed" is distinguishable from zero.
	HostCount *int `json:"hostCount,omitempty"`
}

// GroupRule defines dynamic group membership over stable host attributes. Live
// metrics are deliberately excluded — membership (and thus access) must not flap
// with disk/load. A host matches when every non-empty condition holds.
type GroupRule struct {
	Environment      string   `json:"environment,omitempty"`
	TagsAll          []string `json:"tagsAll,omitempty"` // host must carry ALL of these tags
	TagsAny          []string `json:"tagsAny,omitempty"` // host must carry AT LEAST ONE
	OSContains       string   `json:"osContains,omitempty"`
	HostnameContains string   `json:"hostnameContains,omitempty"`
}

// Empty reports whether the rule has no conditions (matches nothing — a safe
// default rather than "all hosts").
func (r *GroupRule) Empty() bool {
	return r == nil || (r.Environment == "" && len(r.TagsAll) == 0 && len(r.TagsAny) == 0 &&
		r.OSContains == "" && r.HostnameContains == "")
}

// Host is a managed Linux system.
type Host struct {
	ID          uuid.UUID `json:"id"`
	Hostname    string    `json:"hostname"`
	Description string    `json:"description"`
	Environment string    `json:"environment"`
	Owner       string    `json:"owner"`
	Address     string    `json:"address,omitempty"`
	WGAddress   string    `json:"wgAddress,omitempty"`
	// Overlay is the per-host reachability transport chosen at enrollment: "" (use the
	// deployment default PROV_OVERLAY), "wireguard" or "openvpn". The
	// assigned overlay address lives in WGAddress regardless of transport.
	Overlay  string   `json:"overlay,omitempty"`
	SSHPort  int      `json:"sshPort"`
	SSHUser  string   `json:"sshUser"`
	Tags     []string `json:"tags"`
	Enrolled bool     `json:"enrolled"`
	// AuthMethod is how the host authenticates: prov_cert (default, ephemeral
	// certificates) | vault_password | vault_ssh_key (a vaulted credential injected
	// at connect time). CredentialID references the vault secret when vaulted.
	AuthMethod   string     `json:"authMethod"`
	CredentialID *uuid.UUID `json:"credentialId,omitempty"`
	// Protocol is how Provenance reaches the host: ssh (default; terminal/SFTP) or rdp
	// (Windows desktop brokered through guacd, on RDPPort).
	Protocol string `json:"protocol"`
	// AccessPosture is what this host's access path actually guarantees, derived from
	// AuthMethod, Protocol and WGAddress rather than stored. Computed on read, so it
	// cannot describe how the host used to be configured. See internal/hosttrust.
	AccessPosture *hosttrust.Posture `json:"accessPosture,omitempty"`
	RDPPort       int                `json:"rdpPort"`
	RDPOptions    RDPOptions         `json:"rdpOptions"`
	// Options are generic per-host device options (JSONB). Currently: marking a host
	// as a RouterOS API device so a playbook run tunnels its API port through the jump.
	Options   HostOptions `json:"options"`
	CreatedAt time.Time   `json:"createdAt"`
	UpdatedAt time.Time   `json:"updatedAt"`
	// MaintenanceUntil, when set to a future time, marks the host "in maintenance":
	// offline/recovered alerts and dashboard attention items are suppressed.
	MaintenanceUntil *time.Time `json:"maintenanceUntil,omitempty"`

	Groups    []string       `json:"groups,omitempty"`
	Inventory *HostInventory `json:"inventory,omitempty"`
	Status    *HostStatus    `json:"status,omitempty"`
	Metrics   *HostMetrics   `json:"metrics,omitempty"`
}

// InMaintenance reports whether the host is currently within a maintenance window,
// during which offline/recovered alerts and dashboard attention items are suppressed.
func (h *Host) InMaintenance() bool {
	return h.MaintenanceUntil != nil && h.MaintenanceUntil.After(time.Now())
}

// HostOptions are generic per-host device options stored as JSONB. DeviceType marks the
// kind of device: "" (generic Linux/server) or "routeros" (MikroTik managed over its
// binary API). For a RouterOS device a playbook run opens an API tunnel to APIPort
// (default 8728) through the jump host so a community.routeros.api play can reach it —
// RouterOS's SSH exec channel is unusable for automation, so the API is the reliable path.
type HostOptions struct {
	DeviceType string `json:"deviceType,omitempty"` // "" (generic) | "routeros"
	APIPort    int    `json:"apiPort,omitempty"`
	// RouterOSAPI is the legacy flag that predates DeviceType; still honored for hosts
	// configured before the device-type selector so they keep API management.
	RouterOSAPI bool `json:"routerOsApi,omitempty"`
}

// IsRouterOS reports whether the host is a MikroTik RouterOS device managed over the API.
func (h *Host) IsRouterOS() bool {
	return h.Options.DeviceType == "routeros" || h.Options.RouterOSAPI
}

// RouterOSAPIPort returns the RouterOS API port (8728 default) for a RouterOS host, or 0.
func (h *Host) RouterOSAPIPort() int {
	if !h.IsRouterOS() {
		return 0
	}
	if h.Options.APIPort > 0 {
		return h.Options.APIPort
	}
	return 8728
}

// RDPOptions are per-host display/security and clipboard settings applied when
// brokering an RDP session to guacd. Zero values mean "guacd default", preserving
// the original behaviour. Clipboard copy/paste are off unless explicitly enabled —
// they are data-exfiltration surfaces, so a host owner opts in per direction.
type RDPOptions struct {
	Security      string `json:"security,omitempty"`      // any (default) | nla | tls | rdp | vmconnect
	ColorDepth    int    `json:"colorDepth,omitempty"`    // 0 (default) | 8 | 16 | 24 | 32
	Width         int    `json:"width,omitempty"`         // 0 = use the browser's size
	Height        int    `json:"height,omitempty"`        // 0 = use the browser's size
	DPI           int    `json:"dpi,omitempty"`           // 0 = guacd default (96)
	DisableAudio  bool   `json:"disableAudio,omitempty"`  // mute the remote audio channel
	EnableTheming bool   `json:"enableTheming,omitempty"` // wallpaper + theming + font smoothing
	Domain        string `json:"domain,omitempty"`        // Windows/AD domain to authenticate against

	ClipboardCopy  bool `json:"clipboardCopy,omitempty"`  // allow remote -> local clipboard
	ClipboardPaste bool `json:"clipboardPaste,omitempty"` // allow local -> remote clipboard

	// Drive redirection (file transfer) exposes a virtual drive in the RDP session.
	// Off unless EnableDrive; each transfer direction is separately gated.
	EnableDrive   bool `json:"enableDrive,omitempty"`
	DriveUpload   bool `json:"driveUpload,omitempty"`   // allow browser -> drive
	DriveDownload bool `json:"driveDownload,omitempty"` // allow drive -> browser
}

// DiskFS is one mounted filesystem's usage.
type DiskFS struct {
	Mount      string  `json:"mount"`
	SizeBytes  int64   `json:"sizeBytes"`
	UsedBytes  int64   `json:"usedBytes"`
	AvailBytes int64   `json:"availBytes"`
	UsePct     float64 `json:"usePct"`
}

// NetInterface is a network interface with its addresses (CIDR form).
type NetInterface struct {
	Name  string   `json:"name"`
	Addrs []string `json:"addrs"`
}

// HostNetwork holds a host's network facts.
type HostNetwork struct {
	Interfaces     []NetInterface `json:"interfaces,omitempty"`
	PrimaryIP      string         `json:"primaryIp,omitempty"`
	DefaultGateway string         `json:"defaultGateway,omitempty"`
	DefaultIface   string         `json:"defaultIface,omitempty"`
}

// HostMetrics is periodically-collected resource usage (disk, memory, load,
// network), refreshed by the monitor on every probe.
type HostMetrics struct {
	Disk           []DiskFS     `json:"disk,omitempty"`
	MinDiskFreePct *float64     `json:"minDiskFreePct,omitempty"`
	MemTotalMB     int64        `json:"memTotalMb"`
	MemAvailableMB int64        `json:"memAvailableMb"`
	MemUsedPct     *float64     `json:"memUsedPct,omitempty"`
	Load1          *float64     `json:"load1,omitempty"`
	Load5          *float64     `json:"load5,omitempty"`
	Load15         *float64     `json:"load15,omitempty"`
	LoadPerCore    *float64     `json:"loadPerCore,omitempty"`
	Network        *HostNetwork `json:"network,omitempty"`
	PrimaryIP      string       `json:"primaryIp,omitempty"`
	CollectedAt    *time.Time   `json:"collectedAt,omitempty"`
}

// HostInventory holds collected facts about a host.
// ListeningPort is one bound socket on a host.
type ListeningPort struct {
	Proto   string `json:"proto"`   // tcp | udp
	Address string `json:"address"` // the bound address, as the host reports it
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"` // owning process, when the host will say
	// Exposed is true when the socket is bound to a wildcard address rather than
	// loopback. It is the difference between "postgres is running" and "postgres
	// is reachable", which is the whole reason to collect this.
	Exposed bool `json:"exposed"`
}

type HostInventory struct {
	OSName        string     `json:"osName"`
	OSVersion     string     `json:"osVersion"`
	KernelVersion string     `json:"kernelVersion"`
	Architecture  string     `json:"architecture"`
	SSHVersion    string     `json:"sshVersion"`
	CPUCount      int        `json:"cpuCount"`
	MemoryMB      int64      `json:"memoryMb"`
	CollectedAt   *time.Time `json:"collectedAt,omitempty"`

	// Pending package updates (nil = not yet checked). SecurityUpdates is the
	// subset flagged as security fixes where the package manager reports it.
	UpdatesAvailable *int       `json:"updatesAvailable,omitempty"`
	SecurityUpdates  *int       `json:"securityUpdates,omitempty"`
	UpdatesCheckedAt *time.Time `json:"updatesCheckedAt,omitempty"`
	// UpdatePackages is the actual pending-update package list (bounded), so the UI and
	// the assistant can answer "which packages need updating on host X", not just how
	// many. Nil = not yet collected; empty = collected and up to date.
	UpdatePackages []PendingUpdate `json:"updatePackages,omitempty"`
	// ListeningPorts is what the host actually has bound, with the process that
	// owns each socket. Nil = not yet collected; empty = collected and nothing is
	// listening.
	//
	// This is the half vulnerability scanning cannot see. Grype reads the package
	// database and reports that a vulnerable openssl is installed; it has no way
	// to say whether anything is serving on it, or on which interface. A CVE in a
	// library nothing has loaded and a CVE in something bound to 0.0.0.0 are very
	// different findings and looked identical.
	ListeningPorts []ListeningPort `json:"listeningPorts,omitempty"`
	PortsCheckedAt *time.Time      `json:"portsCheckedAt,omitempty"`

	// Containers is what the host is actually running. Nothing else in this
	// product knew a container existed: vulnerability scanning reads the host's
	// package database, so a machine running twenty containers looked like a
	// machine with almost nothing on it.
	//
	// ContainersStatus says WHY the list is what it is. An empty list is a real
	// answer only when the host could be asked -- Docker's socket is root-owned
	// and the monitor runs without sudo, so a host whose monitor account is not
	// in the docker group answers nothing, and rendering that as "no containers"
	// would turn an unanswered question into a clean bill of health.
	Containers       []Container `json:"containers,omitempty"`
	ContainersStatus string      `json:"containersStatus,omitempty"`
	// ContainersDetail is WHY, when the status is not ok. "no_access" alone tells
	// an operator that something is wrong and nothing about what to do — and its
	// two causes (a socket they lack the group for; a daemon that is not running)
	// need opposite actions.
	ContainersDetail    string     `json:"containersDetail,omitempty"`
	ContainersCheckedAt *time.Time `json:"containersCheckedAt,omitempty"`
	// ObsoletePackages are installed packages offered by no configured repository
	// (apt's [installed,local] / dnf "extras") — orphaned leftovers from in-place
	// distribution upgrades. Used to classify a vulnerability whose package can't be
	// updated (the fix is to remove it). Nil = not yet collected; empty = none.
	ObsoletePackages []string `json:"obsoletePackages,omitempty"`

	// NetworkMounts is what this host mounts from another machine. Nil = not yet
	// collected; empty = collected and nothing is mounted over the network.
	//
	// This is the evidence behind a storage dependency. The topology graph is
	// asserted by an operator -- as it must be, because no machine knows it is a
	// guest of a particular hypervisor -- but a host absolutely does know that its
	// /mnt/media arrives from nas over NFS, and a graph nobody ever checks against
	// the machines goes stale without saying so.
	NetworkMounts   []NetworkMount `json:"networkMounts,omitempty"`
	MountsCheckedAt *time.Time     `json:"mountsCheckedAt,omitempty"`
	// Virtualisation is what the host says it is running on ("kvm", "vmware",
	// "lxc", "none"), from systemd-detect-virt. It says that a host IS a guest,
	// never whose -- a guest cannot see its hypervisor -- which is exactly enough
	// to suggest an edge when the estate has one hypervisor and to say nothing when
	// it has two.
	Virtualisation string `json:"virtualisation,omitempty"`

	// RebootRequired says the host installed something that only takes effect at
	// the next boot -- a kernel, the C library, systemd -- and has not rebooted
	// since. Nil = not checked yet. Until it reboots the host is running the old
	// code, so a vulnerability the update fixed is still live in memory even though
	// the pending-update count says the host is current.
	RebootRequired *bool `json:"rebootRequired,omitempty"`
	// RebootReason says what the check found: the packages that asked for it, an
	// installed kernel newer than the running one, or needs-restarting's verdict.
	RebootReason string `json:"rebootReason,omitempty"`
	// RebootRequiredSince is when the pending change was installed (the mtime of
	// the marker file or of the newer kernel image), or first noticed when the
	// host cannot say.
	RebootRequiredSince *time.Time `json:"rebootRequiredSince,omitempty"`
	// NewestKernel is the newest kernel installed in /boot, beside KernelVersion
	// (the one running). Empty when the host has no /boot kernels (a container).
	NewestKernel    string     `json:"newestKernel,omitempty"`
	RebootCheckedAt *time.Time `json:"rebootCheckedAt,omitempty"`

	// AptSources are the repositories the host's apt actually reads, one entry per
	// index (uri, suite, component, architecture), from `apt-get indextargets`.
	// Nil = not collected; empty = collected, and the host has no apt. They tell
	// the mirror-freshness check which mirrors and suites the fleet depends on.
	AptSources          []AptSource `json:"aptSources,omitempty"`
	AptSourcesCheckedAt *time.Time  `json:"aptSourcesCheckedAt,omitempty"`
}

// AptSource is one package index a host's apt reads.
type AptSource struct {
	URI       string `json:"uri"`
	Suite     string `json:"suite"`
	Component string `json:"component"`
	Arch      string `json:"arch"`
}

// NetworkMount is one filesystem this host mounts from another machine.
type NetworkMount struct {
	// Source as the kernel reports it: "10.10.0.9:/tank/media", "//nas/share".
	Source string `json:"source"`
	// Server is the host part of Source -- a name or an address -- which is what
	// gets matched against the fleet. Split here rather than in the UI because
	// every fstype spells it differently and getting it wrong invents a dependency.
	Server string `json:"server"`
	Target string `json:"target"`
	FSType string `json:"fsType"`
}

// PendingUpdate is one upgradable package on a host.
type PendingUpdate struct {
	Package    string `json:"package"`
	NewVersion string `json:"newVersion,omitempty"`
	Security   bool   `json:"security,omitempty"`
}

// HostStatus is the live health of a host.
type HostStatus struct {
	Status        string     `json:"status"` // online|offline|unknown
	SSHOK         bool       `json:"sshOk"`
	WGOK          bool       `json:"wgOk"`
	LatencyMS     *int       `json:"latencyMs,omitempty"`
	UptimeSeconds *int64     `json:"uptimeSeconds,omitempty"`
	LastSuccessAt *time.Time `json:"lastSuccessAt,omitempty"`
	LastFailureAt *time.Time `json:"lastFailureAt,omitempty"`
	LastError     string     `json:"lastError,omitempty"`
	CheckedAt     *time.Time `json:"checkedAt,omitempty"`
}

// HostStatusEvent is one recorded online<->offline transition, the raw material
// for availability/downtime history ("was anything down overnight?"). The monitor
// appends one whenever a host crosses the reachability boundary.
type HostStatusEvent struct {
	ID         uuid.UUID `json:"id"`
	HostID     uuid.UUID `json:"hostId"`
	Hostname   string    `json:"hostname,omitempty"`
	FromStatus string    `json:"fromStatus"`
	ToStatus   string    `json:"toStatus"`
	LastError  string    `json:"lastError,omitempty"`
	At         time.Time `json:"at"`
}

// Session is a browser login session that owns an ephemeral SSH identity.
// Container is one running container on a host.
type Container struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Image string `json:"image"`
	// Repository and Tag are Image split for display and for matching an update
	// against what is running. Parsed on the server, because a registry may carry
	// a port (registry.example.com:5000/app) and splitting on the first colon
	// gets that wrong in a way nobody notices until it is their registry.
	Repository string `json:"repository,omitempty"`
	Tag        string `json:"tag,omitempty"`
	// Digest pins what is ACTUALLY running. A tag moves: "nginx:1.25" says
	// nothing about which nginx:1.25, and both vulnerability scanning and update
	// detection need the answer rather than the label.
	Digest string `json:"digest,omitempty"`
	// Digests is every digest this image answers to, and Digest is the first of
	// them.
	//
	// RepoDigests is a list. An image carries more than one entry whenever a
	// registry republishes a multi-arch index over unchanged layers -- a platform
	// added, an attestation changed -- and a host that pulled the tag before and
	// after holds both. Docker does not order them by recency, so reading one
	// arbitrarily is how an up-to-date host reads as behind: python:3.14 was offered
	// as an update it had already taken, and the rollout sent to apply it failed
	// verification against an image that WAS the target.
	Digests []string `json:"digests,omitempty"`
	State   string   `json:"state,omitempty"`
	// Where this container's compose project lives, from its own labels. This is
	// what lets an image be updated in place without Provenance holding a copy of
	// the compose file.
	ComposeProject string `json:"composeProject,omitempty"`
	ComposeService string `json:"composeService,omitempty"`
	ComposeDir     string `json:"composeDir,omitempty"`
	// ComposeFiles is the project's own file list, from
	// com.docker.compose.project.config_files.
	//
	// This was deliberately NOT collected at first, on the grounds that the paths
	// are whatever ran compose saw — a project deployed from inside a container
	// records that container's paths, which do not exist on the host. True, and
	// the answer is to check they exist, not to do without them: the working
	// directory alone means compose re-discovers files by their default names, and
	// a project built from an OVERLAY does not define its services in those files.
	//
	// keith's aptly stack is exactly that: docker-compose.yml plus
	// docker-compose.tls-ui.yml, with the caddy service only in the overlay.
	// Rediscovering the default file found no caddy service, so every rebuild of
	// caddy:2-alpine was reported as an orphaned container that no rollout could
	// ever update — while the container was perfectly ordinary and compose knew
	// exactly which two files described it.
	ComposeFiles []string `json:"composeFiles,omitempty"`
	Status       string   `json:"status,omitempty"`
	Ports        string   `json:"ports,omitempty"`
}

type Session struct {
	ID         uuid.UUID  `json:"id"`
	UserID     uuid.UUID  `json:"userId"`
	IP         string     `json:"ip,omitempty"`
	UserAgent  string     `json:"userAgent,omitempty"`
	MFAPassed  bool       `json:"mfaPassed"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastSeenAt time.Time  `json:"lastSeenAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

// CACert describes a stored CA keypair (private material is never serialized).
type CACert struct {
	ID          uuid.UUID  `json:"id"`
	Kind        string     `json:"kind"` // user|host
	Algo        string     `json:"algo"`
	PublicKey   string     `json:"publicKey"`
	Fingerprint string     `json:"fingerprint"`
	Active      bool       `json:"active"`
	CreatedAt   time.Time  `json:"createdAt"`
	RetiredAt   *time.Time `json:"retiredAt,omitempty"`
	// SigningSince is when this key started signing. Nil on an active key means a
	// rotation's key that is trusted but not signing yet (see migration 0112).
	SigningSince *time.Time `json:"signingSince,omitempty"`
}

// SSHCertificate is issued-certificate metadata (no private key persisted).
type SSHCertificate struct {
	ID           uuid.UUID  `json:"id"`
	Serial       uint64     `json:"serial"`
	Kind         string     `json:"kind"`
	CAKeyID      uuid.UUID  `json:"caKeyId"`
	UserID       *uuid.UUID `json:"userId,omitempty"`
	SessionID    *uuid.UUID `json:"sessionId,omitempty"`
	HostID       *uuid.UUID `json:"hostId,omitempty"`
	KeyID        string     `json:"keyId"`
	Principals   []string   `json:"principals"`
	PublicKey    string     `json:"publicKey"`
	AuditID      uuid.UUID  `json:"auditId"`
	IssuedAt     time.Time  `json:"issuedAt"`
	ExpiresAt    time.Time  `json:"expiresAt"`
	RevokedAt    *time.Time `json:"revokedAt,omitempty"`
	RevokeReason string     `json:"revokeReason,omitempty"`
}

// SSHSession records a single terminal session.
type SSHSession struct {
	ID         uuid.UUID  `json:"id"`
	SessionID  *uuid.UUID `json:"sessionId,omitempty"`
	UserID     *uuid.UUID `json:"userId,omitempty"`
	HostID     *uuid.UUID `json:"hostId,omitempty"`
	Username   string     `json:"username"`
	Hostname   string     `json:"hostname"`
	CertSerial *uint64    `json:"certSerial,omitempty"`
	Status     string     `json:"status"`
	StartedAt  time.Time  `json:"startedAt"`
	EndedAt    *time.Time `json:"endedAt,omitempty"`
	ExitCode   *int       `json:"exitCode,omitempty"`
	BytesIn    int64      `json:"bytesIn"`
	BytesOut   int64      `json:"bytesOut"`
	ClientIP   string     `json:"clientIp,omitempty"`

	// HasRecording is populated by the list endpoint (not stored).
	HasRecording bool `json:"hasRecording"`
}

// Recording is replay metadata for an SSH session.
type Recording struct {
	ID           uuid.UUID `json:"id"`
	SSHSessionID uuid.UUID `json:"sshSessionId"`
	Format       string    `json:"format"`
	Path         string    `json:"-"`
	SizeBytes    int64     `json:"sizeBytes"`
	DurationMS   int64     `json:"durationMs"`
	SHA256       string    `json:"sha256"`
	CreatedAt    time.Time `json:"createdAt"`
}

// RDPRecording is replay metadata for an RDP (Windows desktop) session. The
// recording itself is a Guacamole-protocol stream written by guacd to a shared
// volume; Path (hidden from JSON) points at that file.
type RDPRecording struct {
	ID         uuid.UUID  `json:"id"`
	HostID     *uuid.UUID `json:"hostId,omitempty"`
	UserID     *uuid.UUID `json:"userId,omitempty"`
	Hostname   string     `json:"hostname"`
	ProvUser   string     `json:"provUser"`
	RDPUser    string     `json:"rdpUser"`
	Format     string     `json:"format"`
	Path       string     `json:"-"`
	SizeBytes  int64      `json:"sizeBytes"`
	DurationMS int64      `json:"durationMs"`
	Status     string     `json:"status"`
	ClientIP   string     `json:"clientIp"`
	StartedAt  time.Time  `json:"startedAt"`
	EndedAt    *time.Time `json:"endedAt,omitempty"`
}

// ApprovalRequest is a just-in-time access request.
type ApprovalRequest struct {
	ID            uuid.UUID  `json:"id"`
	RequesterID   uuid.UUID  `json:"requesterId"`
	Requester     string     `json:"requester,omitempty"`
	TargetKind    string     `json:"targetKind"` // host|group
	HostID        *uuid.UUID `json:"hostId,omitempty"`
	GroupID       *uuid.UUID `json:"groupId,omitempty"`
	TargetName    string     `json:"targetName,omitempty"`
	Reason        string     `json:"reason"`
	TicketRef     string     `json:"ticketRef,omitempty"`
	RequestedSecs int64      `json:"requestedSecs"`
	Status        string     `json:"status"`
	DecidedBy     *uuid.UUID `json:"decidedBy,omitempty"`
	DecidedByName string     `json:"decidedByName,omitempty"`
	DecidedAt     *time.Time `json:"decidedAt,omitempty"`
	DecisionNote  string     `json:"decisionNote,omitempty"`
	GrantedSecs   *int64     `json:"grantedSecs,omitempty"`
	// Sudo: the request asked for root, not only access.
	Sudo      bool      `json:"sudo"`
	CreatedAt time.Time `json:"createdAt"`
}

// ExpiredGrant describes a temporary permission that the reaper just expired,
// with enough context to notify the user whose access ended.
type ExpiredGrant struct {
	RequestID  *uuid.UUID
	UserID     uuid.UUID
	Username   string
	UserEmail  string
	TargetKind string // host|group
	TargetName string
}

// TemporaryPermission is a time-boxed grant created from an approval.
type TemporaryPermission struct {
	ID        uuid.UUID  `json:"id"`
	RequestID *uuid.UUID `json:"requestId,omitempty"`
	UserID    uuid.UUID  `json:"userId"`
	HostID    *uuid.UUID `json:"hostId,omitempty"`
	GroupID   *uuid.UUID `json:"groupId,omitempty"`
	GrantedAt time.Time  `json:"grantedAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	// Sudo: this grant lands the user in the privileged account until it expires.
	Sudo bool `json:"sudo"`
}

// EnrollmentJob tracks an automated host onboarding run.
type EnrollmentJob struct {
	ID         uuid.UUID        `json:"id"`
	HostID     *uuid.UUID       `json:"hostId,omitempty"`
	Target     string           `json:"target"`
	OSHint     string           `json:"osHint,omitempty"`
	Status     string           `json:"status"`
	Steps      []EnrollmentStep `json:"steps"`
	Error      string           `json:"error,omitempty"`
	CreatedBy  *uuid.UUID       `json:"createdBy,omitempty"`
	CreatedAt  time.Time        `json:"createdAt"`
	StartedAt  *time.Time       `json:"startedAt,omitempty"`
	FinishedAt *time.Time       `json:"finishedAt,omitempty"`
}

// EnrollmentStep is one recorded step in an enrollment job.
type EnrollmentStep struct {
	Name      string    `json:"name"`
	Status    string    `json:"status"` // ok|failed|skipped
	Detail    string    `json:"detail,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// AuditEvent is one entry in the tamper-evident audit chain.
type AuditEvent struct {
	Seq        int64      `json:"seq"`
	ID         uuid.UUID  `json:"id"`
	ActorID    *uuid.UUID `json:"actorId,omitempty"`
	ActorName  string     `json:"actorName,omitempty"`
	Action     string     `json:"action"`
	TargetKind string     `json:"targetKind,omitempty"`
	TargetID   string     `json:"targetId,omitempty"`
	// TargetName is a display-only, human-readable name for the target (e.g. the
	// username or hostname behind TargetID). It is resolved at read time for the
	// UI and never persisted or part of the hash chain.
	TargetName string         `json:"targetName,omitempty"`
	IP         string         `json:"ip,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
	PrevHash   string         `json:"prevHash"`
	Hash       string         `json:"hash"`
	CreatedAt  time.Time      `json:"createdAt"`
}

// AuthEvent is a login/security event.
type AuthEvent struct {
	ID        int64          `json:"id"`
	UserID    *uuid.UUID     `json:"userId,omitempty"`
	Username  string         `json:"username,omitempty"`
	Event     string         `json:"event"`
	IP        string         `json:"ip,omitempty"`
	UserAgent string         `json:"userAgent,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
	CreatedAt time.Time      `json:"createdAt"`
}

// HostScan is one OpenSCAP security/compliance scan run against a host. The
// full HTML report lives on disk (ReportPath); the summary fields are parsed
// from the results for listing without opening the report.
type HostScan struct {
	ID           uuid.UUID  `json:"id"`
	HostID       uuid.UUID  `json:"hostId"`
	Hostname     string     `json:"hostname,omitempty"`
	RequestedBy  *uuid.UUID `json:"requestedBy,omitempty"`
	Requester    string     `json:"requester,omitempty"`
	Profile      string     `json:"profile,omitempty"`
	ProfileTitle string     `json:"profileTitle,omitempty"`
	Benchmark    string     `json:"benchmark,omitempty"`
	Status       string     `json:"status"` // pending|running|completed|failed
	Score        *float64   `json:"score,omitempty"`
	PassCount    int        `json:"passCount"`
	FailCount    int        `json:"failCount"`
	OtherCount   int        `json:"otherCount"`
	TotalRules   int        `json:"totalRules"`
	Error        string     `json:"error,omitempty"`
	SkipRules    []string   `json:"skipRules,omitempty"`
	Scheduled    bool       `json:"scheduled"`
	StartedAt    *time.Time `json:"startedAt,omitempty"`
	FinishedAt   *time.Time `json:"finishedAt,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
}

// ScanProfile is a SCAP profile available in a host's datastream.
type ScanProfile struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// ReviewScope selects which grants an access review snapshots.
type ReviewScope struct {
	Type    string      `json:"type"` // all | group | user
	GroupID *uuid.UUID  `json:"groupId,omitempty"`
	UserIDs []uuid.UUID `json:"userIds,omitempty"`
}

// AccessReview is an access-certification campaign: a point-in-time snapshot of
// access grants to be kept or revoked by a reviewer.
type AccessReview struct {
	ID          uuid.UUID   `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Scope       ReviewScope `json:"scope"`
	Status      string      `json:"status"`
	CreatedBy   string      `json:"createdBy,omitempty"`
	CreatedAt   time.Time   `json:"createdAt"`
	DueAt       *time.Time  `json:"dueAt,omitempty"`
	CompletedAt *time.Time  `json:"completedAt,omitempty"`
	Total       int         `json:"total"`
	Pending     int         `json:"pending"`
	Kept        int         `json:"kept"`
	Revoked     int         `json:"revoked"`
}

// AccessReviewItem is one grant under review: a user's access to a group or host.
type AccessReviewItem struct {
	ID           uuid.UUID  `json:"id"`
	SubjectUser  string     `json:"subjectUser"`
	SubjectIsSvc bool       `json:"subjectIsServiceAccount"`
	GrantKind    string     `json:"grantKind"`    // group_membership | direct_host
	ResourceKind string     `json:"resourceKind"` // group | host
	ResourceName string     `json:"resourceName"`
	Decision     string     `json:"decision"` // pending | keep | revoke
	Note         string     `json:"note,omitempty"`
	DecidedBy    string     `json:"decidedBy,omitempty"`
	DecidedAt    *time.Time `json:"decidedAt,omitempty"`
}

// VulnScan is one vulnerability scan of a host (package CVE matching via Grype),
// with a per-severity breakdown. The counts are DISTINCT CVEs, not finding rows: one
// source package fans out across many binary packages, so counting rows inflated
// every total. VulnFinding rows stay per CVE-on-package for the drill-down.
type VulnScan struct {
	ID        uuid.UUID `json:"id"`
	HostID    uuid.UUID `json:"hostId"`
	Hostname  string    `json:"hostname,omitempty"`
	Requester string    `json:"requester"`
	Scheduled bool      `json:"scheduled"`
	Status    string    `json:"status"`
	Error     string    `json:"error,omitempty"`
	// Warning is set on a scan that COMPLETED but whose numbers understate what is
	// there — e.g. a Windows scan run with no MSRC mapping imported, which reports the
	// missing updates with no CVEs and therefore zero of every severity. Distinct from
	// Error, which means the scan produced nothing at all.
	Warning    string     `json:"warning,omitempty"`
	DBBuiltAt  *time.Time `json:"dbBuiltAt,omitempty"`
	Total      int        `json:"total"`
	Critical   int        `json:"critical"`
	High       int        `json:"high"`
	Medium     int        `json:"medium"`
	Low        int        `json:"low"`
	Negligible int        `json:"negligible"`
	Unknown    int        `json:"unknown"`
	Fixable    int        `json:"fixable"`
	WontFix    int        `json:"wontFix"`
	MaxCVSS    float64    `json:"maxCvss"`
	// The severity breakdown of the FIXABLE subset — the CVEs an upgrade clears
	// today. These are the roll-up's headline numbers; Critical/High/Medium above
	// count every fix state and so stay high on a fully-patched host.
	FixableCritical int `json:"fixableCritical"`
	FixableHigh     int `json:"fixableHigh"`
	FixableMedium   int `json:"fixableMedium"`
	// FixableMaxCVSS is the worst score among fixable CVEs — 0 when none are.
	// MaxCVSS is 10.0 on virtually every Linux host and so discriminates nothing.
	FixableMaxCVSS float64    `json:"fixableMaxCvss"`
	StartedAt      *time.Time `json:"startedAt,omitempty"`
	FinishedAt     *time.Time `json:"finishedAt,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
}

// VulnFinding is one CVE affecting one installed package.
// WindowsSoftware is one installed application on a Windows host, from the registry
// Uninstall keys (collected over WinRM). Powers the software inventory and the
// third-party CVE matching.
type WindowsSoftware struct {
	Name        string    `json:"name"`
	Version     string    `json:"version,omitempty"`
	Publisher   string    `json:"publisher,omitempty"`
	CollectedAt time.Time `json:"collectedAt"`
}

// MSRCEntry is one KB→CVE mapping from Microsoft's Security Update Guide (CVRF):
// installing KB remediates CVE, which carries this severity/CVSS. Used to enrich
// Windows vulnerability findings.
type MSRCEntry struct {
	KB       string  `json:"kb"`
	CVE      string  `json:"cve"`
	Severity string  `json:"severity"`
	CVSS     float64 `json:"cvss"`
	Vector   string  `json:"vector,omitempty"`
	Title    string  `json:"title,omitempty"`
	Release  string  `json:"release,omitempty"`
}

type VulnFinding struct {
	CVE     string `json:"cve"`
	Package string `json:"package"`
	// SourcePackage is the source/upstream package grype resolved Package to before
	// matching. Distro trackers key on the source, so one source fans its CVEs out
	// across every binary it builds — grouping on this collapses that repetition and
	// names the component that is actually vulnerable. Empty on scans recorded
	// before it was captured, and on matches with no upstream (CPE/Windows paths).
	SourcePackage    string `json:"sourcePackage,omitempty"`
	InstalledVersion string `json:"installedVersion"`
	FixedVersion     string `json:"fixedVersion,omitempty"`
	// FixState is the scanner's verdict on whether a fix exists at all — one of the
	// FixState* constants. An empty FixedVersion is ambiguous on its own: it covers
	// both "not fixed yet" and "will never be fixed", which triage treats differently.
	FixState    string  `json:"fixState,omitempty"`
	Severity    string  `json:"severity"`
	CVSSScore   float64 `json:"cvssScore"`
	CVSSVector  string  `json:"cvssVector,omitempty"`
	DataSource  string  `json:"dataSource,omitempty"`
	Description string  `json:"description,omitempty"`
	// Aliases are the other IDs the scanner reported for the same vulnerability —
	// the CVE behind a GHSA-keyed finding, most often. Matching on these is what
	// lets "which hosts have CVE-X" find a Go or npm package whose finding is
	// keyed on the GitHub advisory instead.
	Aliases []string `json:"aliases,omitempty"`
	// Remediation classifies HOW to fix this finding on the specific host, derived at
	// read time by cross-referencing the host's pending-update and obsolete-package
	// inventory. Not persisted with the scan. Empty when it can't be determined.
	Remediation string `json:"remediation,omitempty"`
	// Exposure is set at read time when a network scan reached a port served by a
	// process this package owns or is loaded into, or when a network check reported
	// the same CVE on this host. Not persisted. See internal/netscan/correlate.go.
	Exposure *NetExposure `json:"exposure,omitempty"`
}

// Fix states reported by the scanner, in order of how actionable they are.
// FixStateFixed is the only one an upgrade can resolve today; FixStateWontFix will
// never become actionable, so it belongs outside the headline count rather than in it.
const (
	FixStateFixed    = "fixed"     // a fixed version exists and this host is behind it
	FixStateNotFixed = "not-fixed" // acknowledged upstream, no fix shipped yet
	FixStateWontFix  = "wont-fix"  // assessed upstream and deliberately not fixed
	FixStateUnknown  = "unknown"   // no fix data
)

// fixStateRank orders states most-actionable first, so a CVE spanning several
// packages takes the best (most actionable) state any of them reports.
var fixStateRank = map[string]int{
	FixStateFixed:    0,
	FixStateNotFixed: 1,
	FixStateWontFix:  2,
	FixStateUnknown:  3,
}

// FixStateOf returns a finding's fix state, falling back to the fixed-version check
// for findings recorded before fix_state existed (and for the Windows/MSRC path,
// where the "fixed version" is the KB that remediates the CVE).
func FixStateOf(f VulnFinding) string {
	if s := strings.ToLower(strings.TrimSpace(f.FixState)); s != "" {
		if _, ok := fixStateRank[s]; ok {
			return s
		}
	}
	if strings.TrimSpace(f.FixedVersion) != "" {
		return FixStateFixed
	}
	return FixStateUnknown
}

// MoreActionableFixState returns whichever of two fix states is more actionable.
func MoreActionableFixState(a, b string) string {
	ra, ok := fixStateRank[a]
	if !ok {
		ra = fixStateRank[FixStateUnknown]
	}
	rb, ok := fixStateRank[b]
	if !ok {
		rb = fixStateRank[FixStateUnknown]
	}
	if rb < ra {
		return b
	}
	return a
}

// kernelSources are the source packages distributions track kernel CVEs under.
// Debian and Ubuntu both use `linux` (with signed/hwe variants building from it);
// RPM distributions use `kernel`.
var kernelSources = map[string]bool{
	"linux": true, "linux-signed": true, "linux-signed-amd64": true,
	"linux-signed-arm64": true, "linux-latest": true,
	"kernel": true, "kernel-rt": true,
}

// kernelBinaryPrefixes are the binary packages that ARE the kernel — as opposed to
// the userspace helpers built from the same source, which merely inherit its CVEs.
var kernelBinaryPrefixes = []string{"linux-image", "kernel-core", "kernel-modules", "kernel-uek"}

// IsKernelSourceFinding reports whether a finding is a KERNEL CVE that grype
// attributed to a non-kernel binary package.
//
// This is the single largest distortion in a Linux roll-up. Debian ships the
// kernel's userspace helpers — cpupower, the headers, kbuild, libc-dev — from the
// same `linux` source package the security tracker keys kernel CVEs on, so grype
// matches every kernel CVE against them. On a sampled host, libcpupower1 and
// linux-cpupower carried 227 of 547 critical+high CVEs while the actual
// linux-image-* packages matched nothing at all (Debian's signed images build from
// linux-signed-amd64, which the tracker does not key on). The result is a real list
// of kernel vulnerabilities filed under a CPU-frequency utility, evaluated at
// whatever version that helper happens to sit at rather than the running kernel's.
//
// The findings are not false — the kernel really is affected — so they are labelled
// rather than dropped. Callers use this to attribute them to the kernel and to show
// which version was actually matched.
func IsKernelSourceFinding(f VulnFinding) bool {
	src := strings.ToLower(strings.TrimSpace(f.SourcePackage))
	if !kernelSources[src] {
		return false
	}
	pkg := strings.ToLower(strings.TrimSpace(f.Package))
	for _, p := range kernelBinaryPrefixes {
		if strings.HasPrefix(pkg, p) {
			return false // the kernel itself: correctly attributed already
		}
	}
	return true
}

// VulnComponent returns the name a finding should be reported under: the source
// package when one is known, falling back to the binary package for scans recorded
// before source capture and for CPE matches that have no upstream.
func VulnComponent(f VulnFinding) string {
	if s := strings.TrimSpace(f.SourcePackage); s != "" {
		return s
	}
	return f.Package
}

// Remediation categories for a vulnerability finding on a host.
const (
	RemediationUpdate      = "update"      // fix is available via the package manager (apt/dnf upgrade)
	RemediationRemove      = "remove"      // package is orphaned/obsolete (no repo offers it) — purge it
	RemediationUnavailable = "unavailable" // a fix exists upstream but this host's package manager isn't offering it (held / no-DSA / needs OS upgrade)
)

// ClassifyRemediation determines how a finding should be fixed on a host, given the
// host's set of obsolete packages (installed but in no repo) and pending updates.
// updatesKnown is true once the host has had at least one successful update check —
// only then can absence from the pending list be read as "no fix offered". Returns
// "" when it can't be determined (e.g. no fix version and not obsolete).
func ClassifyRemediation(f VulnFinding, obsolete, pending map[string]bool, updatesKnown bool) string {
	// Orphaned wins: if the package isn't offered by any repo, no update can fix it —
	// regardless of what the scanner lists as the fixed version.
	if obsolete[f.Package] {
		return RemediationRemove
	}
	if pending[f.Package] {
		return RemediationUpdate
	}
	// A fix exists upstream but the package manager isn't offering it, and we've
	// actually checked for updates: it's held, marked no-DSA, or needs an OS upgrade.
	if f.FixedVersion != "" && updatesKnown {
		return RemediationUnavailable
	}
	return ""
}

// AssistantHostRow is a compact host record returned to the AI assistant's
// query tool (one row per host, joined from status/metrics/inventory).
type AssistantHostRow struct {
	Hostname         string     `json:"hostname"`
	Environment      string     `json:"environment,omitempty"`
	Status           string     `json:"status"`
	PrimaryIP        string     `json:"primaryIp,omitempty"`
	OSName           string     `json:"os,omitempty"`
	OSVersion        string     `json:"osVersion,omitempty"`
	Kernel           string     `json:"kernel,omitempty"`
	Architecture     string     `json:"arch,omitempty"`
	CPUCount         int        `json:"cpuCount,omitempty"`
	MemoryTotalMB    int64      `json:"memoryMb,omitempty"`
	SSHVersion       string     `json:"sshVersion,omitempty"`
	UptimeSeconds    *int64     `json:"uptimeSeconds,omitempty"`
	MinDiskFreePct   *float64   `json:"diskFreePct,omitempty"`
	MemUsedPct       *float64   `json:"memUsedPct,omitempty"`
	LoadPerCore      *float64   `json:"loadPerCore,omitempty"`
	LatencyMS        *int       `json:"latencyMs,omitempty"`
	WGOK             *bool      `json:"wireguardOk,omitempty"`
	LastSeen         *time.Time `json:"lastSeen,omitempty"`
	UpdatesAvailable *int       `json:"updatesAvailable,omitempty"`
	SecurityUpdates  *int       `json:"securityUpdates,omitempty"`
	// RebootRequired / RebootReason: installed changes waiting for the next boot.
	RebootRequired      *bool      `json:"rebootRequired,omitempty"`
	RebootReason        string     `json:"rebootReason,omitempty"`
	RebootRequiredSince *time.Time `json:"rebootRequiredSince,omitempty"`
	Groups              []string   `json:"groups,omitempty"`
	Tags                []string   `json:"tags,omitempty"`
	Owner               string     `json:"owner,omitempty"`
	Enrolled            bool       `json:"enrolled"`
}

// AssistantScanRow is a recent security scan surfaced to the AI assistant.
type AssistantScanRow struct {
	Hostname   string     `json:"hostname"`
	Profile    string     `json:"profile,omitempty"`
	Status     string     `json:"status"`
	Score      *float64   `json:"score,omitempty"`
	PassCount  int        `json:"passCount"`
	FailCount  int        `json:"failCount"`
	Requester  string     `json:"requester,omitempty"`
	Scheduled  bool       `json:"scheduled"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
}

// AssistantComplianceRow is a host's CURRENT compliance posture: its most recent
// OpenSCAP scan, or a NeverScanned marker when the host has none. Distinct from
// AssistantScanRow, which is one entry of the flat recency list — this is the
// per-host roll-up the "latest scan for each host" question actually needs, and a
// host with no scan at all is a finding in its own right, so it is carried here
// rather than silently omitted.
type AssistantComplianceRow struct {
	ScanID       *uuid.UUID `json:"scanId,omitempty"`
	Hostname     string     `json:"hostname"`
	NeverScanned bool       `json:"neverScanned,omitempty"`
	Profile      string     `json:"profile,omitempty"`
	Benchmark    string     `json:"benchmark,omitempty"`
	Status       string     `json:"status,omitempty"`
	Score        *float64   `json:"score,omitempty"`
	PassCount    int        `json:"passCount"`
	FailCount    int        `json:"failCount"`
	OtherCount   int        `json:"otherCount"`
	TotalRules   int        `json:"totalRules"`
	Error        string     `json:"error,omitempty"`
	Scheduled    bool       `json:"scheduled"`
	FinishedAt   *time.Time `json:"finishedAt,omitempty"`
	CreatedAt    *time.Time `json:"createdAt,omitempty"`
}

// AssistantPlaybookRunRow is a recent playbook run surfaced to the AI assistant.
type AssistantPlaybookRunRow struct {
	Playbook   string     `json:"playbook"`
	TargetKind string     `json:"targetKind"`
	TargetName string     `json:"targetName,omitempty"`
	HostCount  int        `json:"hostCount"`
	CheckMode  bool       `json:"checkMode"`
	Status     string     `json:"status"`
	Requester  string     `json:"requester,omitempty"`
	Scheduled  bool       `json:"scheduled"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
}

// AssistantSSHSessionRow is a past (or still-active) SSH session surfaced to
// the AI assistant's session_history tool.
type AssistantSSHSessionRow struct {
	Username  string     `json:"username,omitempty"`
	Hostname  string     `json:"hostname,omitempty"`
	ClientIP  string     `json:"clientIp,omitempty"`
	Status    string     `json:"status"` // active|closed|error
	StartedAt time.Time  `json:"startedAt"`
	EndedAt   *time.Time `json:"endedAt,omitempty"`
}

// AssistantAuditRow is one audit event surfaced to the AI assistant.
type AssistantAuditRow struct {
	Time       time.Time `json:"time"`
	Actor      string    `json:"actor,omitempty"`
	Action     string    `json:"action"`
	TargetKind string    `json:"targetKind,omitempty"`
	TargetID   string    `json:"targetId,omitempty"`
	IP         string    `json:"ip,omitempty"`
	Detail     string    `json:"detail,omitempty"` // compact JSON, truncated
}

// AssistantScheduleRow is a recurring scan/playbook schedule surfaced to the
// AI assistant.
type AssistantScheduleRow struct {
	Name       string     `json:"name"`
	Kind       string     `json:"kind"` // scan | playbook
	Enabled    bool       `json:"enabled"`
	Target     string     `json:"target,omitempty"` // "host web-01" / "group dba"
	Recurrence string     `json:"recurrence"`       // human summary
	LastRunAt  *time.Time `json:"lastRunAt,omitempty"`
	LastStatus string     `json:"lastStatus,omitempty"`
	NextRunAt  *time.Time `json:"nextRunAt,omitempty"`
	Running    bool       `json:"running"`
}

// AssistantTransferRow is one SFTP transfer surfaced to the AI assistant.
type AssistantTransferRow struct {
	Username  string    `json:"username,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Direction string    `json:"direction"` // upload | download
	Path      string    `json:"path"`
	SizeBytes int64     `json:"sizeBytes"`
	Status    string    `json:"status"`
	Time      time.Time `json:"time"`
}

// ScanFinding is one rule outcome from a scan (used to list failures the user
// can choose to remediate).
type ScanFinding struct {
	RuleID          string `json:"ruleId"`
	Title           string `json:"title"`
	Severity        string `json:"severity,omitempty"`
	Result          string `json:"result"`
	AccessImpacting bool   `json:"accessImpacting"`
}

// HostRemediation is one remediation run: the selected rules and its outcome.
type HostRemediation struct {
	ID         uuid.UUID  `json:"id"`
	ScanID     uuid.UUID  `json:"scanId"`
	HostID     uuid.UUID  `json:"hostId"`
	Requester  string     `json:"requester,omitempty"`
	RuleIDs    []string   `json:"ruleIds"`
	Status     string     `json:"status"` // pending|running|completed|failed
	ExitCode   *int       `json:"exitCode,omitempty"`
	Output     string     `json:"output,omitempty"`
	RescanID   *uuid.UUID `json:"rescanId,omitempty"`
	Error      string     `json:"error,omitempty"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
}

// RemediationJob is a lightweight view of a remediation run for the background-
// job log: enough to see which host it targeted, who started it, and whether it
// is still running — without the (potentially large) output blob.
type RemediationJob struct {
	ID         uuid.UUID  `json:"id"`
	HostID     uuid.UUID  `json:"hostId"`
	Hostname   string     `json:"hostname"`
	Requester  string     `json:"requester,omitempty"`
	RuleCount  int        `json:"ruleCount"`
	Status     string     `json:"status"` // pending|running|completed|failed
	ExitCode   *int       `json:"exitCode,omitempty"`
	Error      string     `json:"error,omitempty"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
}
