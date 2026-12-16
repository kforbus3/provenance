package config

import (
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Tunables are the settings an administrator can change in Settings while
// Provenance runs. Each also has an environment variable, so nothing an existing
// deployment's .env says is lost: the value saved in Settings wins, otherwise the
// environment variable, otherwise the built-in default. That is the order the
// scan-timeout and external-secrets settings already used.
//
// What is NOT here, on purpose:
//   - what the process needs before it can reach its database (the database URL,
//     listen address, public URL, environment name);
//   - the master secrets that protect what the database holds, and anything
//     shared with a sidecar container (its URL and token live in compose, and
//     so does PROV_CONTROL_URL, which the image builder bakes into images: a
//     value changed here would leave the two disagreeing);
//   - switches that turn a protection off (insecure host keys, unrecorded or
//     plaintext sessions, the shared fleet principal, peer isolation, audit-log
//     retention): a stolen administrator session must not be able to flip those.
//
// Field names match Config's, which is how the base values are copied across.
type Tunables struct {
	// Sessions and sign-in
	AccessTokenTTL      time.Duration
	RefreshTokenTTL     time.Duration
	SessionIdleTTL      time.Duration
	SessionAbsoluteTTL  time.Duration
	RateLimitPerMin     int
	RateLimitBurst      int
	AuthRateLimitPerMin int
	AuthRateLimitBurst  int

	// SSH certificates and the CA
	UserCertTTL     time.Duration
	CertRenewBefore time.Duration
	CARotateAfter   time.Duration

	// Log collector (Aldgate)
	AldgateURL                   string
	AldgateUser                  string
	AldgatePassword              string
	AldgateConsoleViewerUser     string
	AldgateConsoleViewerPassword string
	AldgateConsoleAdminUser      string
	AldgateConsoleAdminPassword  string

	// Microsoft security updates
	MSRCAPIURL string
	MSRCMonths int

	// Monitoring
	MonitorConcurrency          int
	MonitorOfflineConfirmations int
	MonitorConfirmDelay         time.Duration
	MetricHistorySample         time.Duration
	MetricHistoryRetention      time.Duration
	RDPCollectFacts             bool
	RDPWinRMPorts               []int

	// Jobs and scans
	VulnScanTimeout        time.Duration
	PlaybookTimeout        time.Duration
	NetScanTimeout         time.Duration
	NetScanHostRate        int
	NetScanIncludeJumpHost bool
	ScapContentVersion     string
	MaxUploadBytes         int64
	VaultRotationCheck     time.Duration

	// Containers and the control plane
	RolloutPruneOldImages bool
	ControlPlaneHosts     []string

	// Imaging
	AgentInterval       int
	ImagingNudge        bool
	ImagingSecretPrefix string

	// Maintenance
	ActivityRetention time.Duration
	UpdateChannelURL  string
	LogLevel          string

	// Security
	PQCMode string
}

// SettingKind says how a setting's text is parsed and which control edits it.
type SettingKind string

const (
	KindDuration   SettingKind = "duration"   // Go duration text: 90s, 15m, 12h
	KindInt        SettingKind = "int"        // whole number
	KindBool       SettingKind = "bool"       // true / false
	KindString     SettingKind = "string"     // free text, checked by Pattern if set
	KindSecret     SettingKind = "secret"     // write-only text, sealed at rest
	KindURL        SettingKind = "url"        // absolute http(s) URL, or empty
	KindIntList    SettingKind = "intList"    // comma-separated whole numbers
	KindStringList SettingKind = "stringList" // comma-separated words
	KindEnum       SettingKind = "enum"       // one of Options
)

// SettingDef describes one tunable: where it is stored, which environment
// variable also sets it, how it is shown and what values it accepts.
type SettingDef struct {
	Key   string `json:"key"`   // stored as "runtime:<key>"
	Field string `json:"-"`     // the Tunables (and Config) field
	Env   string `json:"env"`   // environment variable that also sets it
	Group string `json:"group"` // which Settings card shows it
	// Default is the built-in value, in the text form Parse accepts. It is what
	// Load uses when the environment variable is unset (a test holds it to that).
	Default string      `json:"default"`
	Label   string      `json:"label"`
	Help    string      `json:"help"`
	Kind    SettingKind `json:"kind"`
	// Min and Max bound durations and numbers, in the same text form as a value.
	Min string `json:"min,omitempty"`
	Max string `json:"max,omitempty"`
	// ZeroMeans, when set, also allows 0 below Min and says what it does.
	ZeroMeans string   `json:"zeroMeans,omitempty"`
	Options   []string `json:"options,omitempty"`
	Unit      string   `json:"unit,omitempty"`
	// Pattern, for KindString and KindStringList items, is what a value must match.
	Pattern string `json:"-"`
	// Trim is a set of characters stripped from both ends, as Load does.
	Trim string `json:"-"`
}

// Settings groups. The web interface places one card per group.
const (
	GroupSessions     = "auth.sessions"
	GroupCertificates = "auth.certificates"
	GroupAldgate      = "integrations.aldgate"
	GroupMSRC         = "integrations.msrc"
	GroupMonitoring   = "infrastructure.monitoring"
	GroupJobs         = "infrastructure.jobs"
	GroupContainers   = "infrastructure.containers"
	GroupImaging      = "infrastructure.imaging"
	GroupRetention    = "maintenance.retention"
	GroupUpdates      = "maintenance.updates"
	GroupDiagnostics  = "maintenance.diagnostics"
	GroupPQC          = "security.pqc"
)

var (
	versionPattern = `^v?[0-9]+(\.[0-9]+){0,3}$`
	userPattern    = `^[A-Za-z0-9._@-]{1,128}$`
	hostPattern    = `^[A-Za-z0-9.:_-]{1,253}$`
	prefixPattern  = `^[A-Za-z0-9._/-]{1,200}$`
)

// SettingDefs is every tunable, in the order the cards show them.
var SettingDefs = []SettingDef{
	// Sessions and sign-in
	{Key: "auth.access_token_ttl", Default: "15m", Field: "AccessTokenTTL", Env: "PROV_ACCESS_TOKEN_TTL", Group: GroupSessions,
		Label: "Access token lifetime", Kind: KindDuration, Min: "1m", Max: "24h",
		Help: "How long a browser's access token lasts before it is refreshed. Short is safer; the refresh is invisible."},
	{Key: "auth.refresh_token_ttl", Default: "720h", Field: "RefreshTokenTTL", Env: "PROV_REFRESH_TOKEN_TTL", Group: GroupSessions,
		Label: "Refresh token lifetime", Kind: KindDuration, Min: "1h", Max: "8760h",
		Help: "The longest a sign-in can be kept alive by refreshing. The session limits below end it sooner."},
	{Key: "auth.session_idle_ttl", Default: "30m", Field: "SessionIdleTTL", Env: "PROV_SESSION_IDLE_TTL", Group: GroupSessions,
		Label: "Idle sign-out", Kind: KindDuration, Min: "1m", Max: "720h",
		Help: "A session with no activity for this long is signed out."},
	{Key: "auth.session_absolute_ttl", Default: "12h", Field: "SessionAbsoluteTTL", Env: "PROV_SESSION_ABSOLUTE_TTL", Group: GroupSessions,
		Label: "Maximum session length", Kind: KindDuration, Min: "5m", Max: "720h",
		Help: "Every session is signed out this long after sign-in, active or not."},
	{Key: "auth.rate_limit_per_min", Default: "600", Field: "RateLimitPerMin", Env: "PROV_RATE_LIMIT_PER_MIN", Group: GroupSessions,
		Label: "Requests per minute, per address", Kind: KindInt, Min: "10", Max: "100000",
		Help: "API requests one client address may make per minute before it is slowed down."},
	{Key: "auth.rate_limit_burst", Default: "120", Field: "RateLimitBurst", Env: "PROV_RATE_LIMIT_BURST", Group: GroupSessions,
		Label: "Request burst, per address", Kind: KindInt, Min: "1", Max: "10000",
		Help: "Requests allowed at once above the per-minute rate (a page load makes several)."},
	{Key: "auth.auth_rate_limit_per_min", Default: "20", Field: "AuthRateLimitPerMin", Env: "PROV_AUTH_RATE_LIMIT_PER_MIN", Group: GroupSessions,
		Label: "Sign-in attempts per minute, per address", Kind: KindInt, Min: "1", Max: "1000",
		Help: "Sign-in, MFA and password-reset requests one address may make per minute."},
	{Key: "auth.auth_rate_limit_burst", Default: "10", Field: "AuthRateLimitBurst", Env: "PROV_AUTH_RATE_LIMIT_BURST", Group: GroupSessions,
		Label: "Sign-in burst, per address", Kind: KindInt, Min: "1", Max: "1000",
		Help: "Sign-in requests allowed at once above the per-minute rate."},

	// Certificates
	{Key: "certs.user_cert_ttl", Default: "12h", Field: "UserCertTTL", Env: "PROV_USER_CERT_TTL", Group: GroupCertificates,
		Label: "User certificate lifetime", Kind: KindDuration, Min: "5m", Max: "720h",
		Help: "How long the SSH certificate issued for a terminal or file session is valid."},
	{Key: "certs.renew_before", Default: "3h", Field: "CertRenewBefore", Env: "PROV_CERT_RENEW_BEFORE", Group: GroupCertificates,
		Label: "Renew certificates this early", Kind: KindDuration, Min: "1m", Max: "719h",
		Help: "A certificate this close to expiry is replaced before use. Must be shorter than the lifetime above."},
	{Key: "certs.ca_rotate_after", Default: "8760h", Field: "CARotateAfter", Env: "PROV_CA_ROTATE_AFTER", Group: GroupCertificates,
		Label: "Remind to rotate the CA after", Kind: KindDuration, Min: "24h", Max: "87600h", ZeroMeans: "no reminder",
		Help: "Health warns, and the rotation event fires, once the signing CA is this old."},

	// Aldgate
	{Key: "aldgate.url", Default: "", Field: "AldgateURL", Env: "PROV_ALDGATE_URL", Group: GroupAldgate,
		Label: "Collector URL", Kind: KindURL,
		Help: "OpenSearch address of the Aldgate log collector, e.g. http://aldgate:9200. Empty turns the Logs page off."},
	{Key: "aldgate.user", Default: "admin", Field: "AldgateUser", Env: "PROV_ALDGATE_USER", Group: GroupAldgate,
		Label: "Collector user", Kind: KindString, Pattern: userPattern,
		Help: "Account the backend searches logs with."},
	{Key: "aldgate.password", Default: "", Field: "AldgatePassword", Env: "PROV_ALDGATE_PASSWORD", Group: GroupAldgate,
		Label: "Collector password", Kind: KindSecret,
		Help: "Password for the collector user. Stored encrypted; never shown again."},
	{Key: "aldgate.console_viewer_user", Default: "prov_viewer", Field: "AldgateConsoleViewerUser", Env: "PROV_ALDGATE_CONSOLE_VIEWER_USER", Group: GroupAldgate,
		Label: "Console viewer user", Kind: KindString, Pattern: userPattern,
		Help: "Read-only collector account the embedded log console uses for people who may view logs."},
	{Key: "aldgate.console_viewer_password", Default: "", Field: "AldgateConsoleViewerPassword", Env: "PROV_ALDGATE_CONSOLE_VIEWER_PASSWORD", Group: GroupAldgate,
		Label: "Console viewer password", Kind: KindSecret,
		Help: "Without it, the console asks each person for a collector password."},
	{Key: "aldgate.console_admin_user", Default: "prov_admin", Field: "AldgateConsoleAdminUser", Env: "PROV_ALDGATE_CONSOLE_ADMIN_USER", Group: GroupAldgate,
		Label: "Console admin user", Kind: KindString, Pattern: userPattern,
		Help: "Collector account the console uses for people who may administer logs."},
	{Key: "aldgate.console_admin_password", Default: "", Field: "AldgateConsoleAdminPassword", Env: "PROV_ALDGATE_CONSOLE_ADMIN_PASSWORD", Group: GroupAldgate,
		Label: "Console admin password", Kind: KindSecret,
		Help: "Without it, log administrators get the viewer account."},

	// MSRC
	{Key: "msrc.api_url", Default: "https://api.msrc.microsoft.com", Field: "MSRCAPIURL", Env: "PROV_MSRC_API_URL", Group: GroupMSRC,
		Label: "MSRC API URL", Kind: KindURL,
		Help: "Where Windows security-update data is fetched. Change it only for a mirror."},
	{Key: "msrc.months", Default: "12", Field: "MSRCMonths", Env: "PROV_MSRC_MONTHS", Group: GroupMSRC,
		Label: "Months of updates to load", Kind: KindInt, Min: "1", Max: "60",
		Help: "How many monthly MSRC releases the Windows vulnerability check considers."},

	// Monitoring
	{Key: "monitor.concurrency", Default: "6", Field: "MonitorConcurrency", Env: "PROV_MONITOR_CONCURRENCY", Group: GroupMonitoring,
		Label: "Hosts checked at once", Kind: KindInt, Min: "1", Max: "16",
		Help: "Parallel host checks per sweep. The jump host drops SSH handshakes past about 10."},
	{Key: "monitor.offline_confirmations", Default: "3", Field: "MonitorOfflineConfirmations", Env: "PROV_MONITOR_OFFLINE_CONFIRMATIONS", Group: GroupMonitoring,
		Label: "Failed checks before offline", Kind: KindInt, Min: "1", Max: "10",
		Help: "Consecutive failed probes before a host is reported offline."},
	{Key: "monitor.confirm_delay", Default: "10s", Field: "MonitorConfirmDelay", Env: "PROV_MONITOR_CONFIRM_DELAY", Group: GroupMonitoring,
		Label: "Delay between offline re-checks", Kind: KindDuration, Min: "1s", Max: "5m",
		Help: "How long to wait before probing a failing host again."},
	{Key: "monitor.metric_sample", Default: "5m", Field: "MetricHistorySample", Env: "PROV_METRIC_HISTORY_SAMPLE", Group: GroupMonitoring,
		Label: "Metric history interval", Kind: KindDuration, Min: "1m", Max: "1h",
		Help: "How often a host's CPU, memory and disk are written to history."},
	{Key: "monitor.metric_retention", Default: "720h", Field: "MetricHistoryRetention", Env: "PROV_METRIC_HISTORY_RETENTION", Group: GroupMonitoring,
		Label: "Keep metric history for", Kind: KindDuration, Min: "24h", Max: "8760h", ZeroMeans: "no history",
		Help: "Older samples are deleted. Capacity forecasts need at least a few days."},
	{Key: "monitor.rdp_collect_facts", Default: "true", Field: "RDPCollectFacts", Env: "PROV_RDP_COLLECT_FACTS", Group: GroupMonitoring,
		Label: "Collect Windows facts over WinRM", Kind: KindBool,
		Help: "Read OS, updates and software from Windows hosts during monitoring."},
	{Key: "monitor.winrm_ports", Default: "5986,5985", Field: "RDPWinRMPorts", Env: "PROV_RDP_WINRM_PORTS", Group: GroupMonitoring,
		Label: "WinRM ports", Kind: KindIntList, Min: "1", Max: "65535",
		Help: "Tried in order. 5986 is HTTPS; 5985 cannot work on a default Windows host."},

	// Jobs and scans
	{Key: "jobs.vuln_scan_timeout", Default: "20m", Field: "VulnScanTimeout", Env: "PROV_VULN_SCAN_TIMEOUT", Group: GroupJobs,
		Label: "Vulnerability scan time limit", Kind: KindDuration, Min: "1m", Max: "6h",
		Help: "Per host, queue at the scanner included. Sent to the scanner with each scan, up to its ceiling (GRYPE_SCAN_TIMEOUT_MAX, 6 h). The compliance-scan limit is the Scan card's."},
	{Key: "jobs.playbook_timeout", Default: "30m", Field: "PlaybookTimeout", Env: "PROV_PLAYBOOK_TIMEOUT", Group: GroupJobs,
		Label: "Playbook run time limit", Kind: KindDuration, Min: "1m", Max: "24h",
		Help: "A whole run, every host included. Large inventories need more."},
	{Key: "jobs.netscan_timeout", Default: "12h", Field: "NetScanTimeout", Env: "PROV_NETSCAN_TIMEOUT", Group: GroupJobs,
		Label: "Network scan time limit", Kind: KindDuration, Min: "1h", Max: "72h",
		Help: "How long the backend waits for the network scanner, queue included. Keep it above the scanner's own per-address cap (NETSCAN_TIMEOUT, 6 h by default)."},
	{Key: "jobs.netscan_host_rate", Default: "300", Field: "NetScanHostRate", Env: "PROV_NETSCAN_HOST_RATE", Group: GroupJobs,
		Label: "Network scan rate for managed hosts", Kind: KindInt, Min: "1", Max: "500",
		Help: "Requests per second sent to a managed host. The scanner caps it at NETSCAN_NUCLEI_RATE_MAX (500)."},
	{Key: "jobs.netscan_include_jumphost", Default: "false", Field: "NetScanIncludeJumpHost", Env: "PROV_NETSCAN_INCLUDE_JUMPHOST", Group: GroupJobs,
		Label: "Include the jump host in network scans", Kind: KindBool,
		Help: "Off by default: it is Provenance's own gateway."},
	{Key: "jobs.scap_content_version", Default: "", Field: "ScapContentVersion", Env: "PROV_SCAP_CONTENT_VERSION", Group: GroupJobs,
		Label: "SCAP content version", Kind: KindString, Pattern: versionPattern,
		Help: "Pin a SCAP Security Guide release, e.g. 0.1.79. Empty uses the latest."},
	{Key: "jobs.max_upload_bytes", Default: "5368709120", Field: "MaxUploadBytes", Env: "PROV_MAX_UPLOAD_BYTES", Group: GroupJobs,
		Label: "Largest file upload", Kind: KindInt, Unit: "bytes", Min: "1048576", Max: "1099511627776",
		Help: "Per file, for file transfers to hosts. 5368709120 is 5 GiB."},
	{Key: "jobs.vault_rotation_check", Default: "30m", Field: "VaultRotationCheck", Env: "PROV_VAULT_ROTATION_CHECK", Group: GroupJobs,
		Label: "Check for credentials due rotation every", Kind: KindDuration, Min: "1m", Max: "24h",
		Help: "How often vault credentials with an automatic rotation schedule are checked."},

	// Containers and control plane
	{Key: "containers.prune_old_images", Default: "true", Field: "RolloutPruneOldImages", Env: "PROV_ROLLOUT_PRUNE_OLD_IMAGES", Group: GroupContainers,
		Label: "Remove replaced image versions after a rollout", Kind: KindBool,
		Help: "Keeps the new version, the one it replaced, and every version a stack or container names."},
	{Key: "containers.control_plane_hosts", Default: "", Field: "ControlPlaneHosts", Env: "PROV_CONTROL_PLANE_HOSTS", Group: GroupContainers,
		Label: "Control-plane hosts", Kind: KindStringList, Pattern: hostPattern,
		Help: "Host names or addresses that run Provenance itself; changing one asks for an extra confirmation. A \"control-plane\" tag does the same, and the jump host is found automatically."},

	// Imaging
	{Key: "imaging.agent_interval", Default: "300", Field: "AgentInterval", Env: "PROV_AGENT_INTERVAL", Group: GroupImaging,
		Label: "Agent check-in interval", Kind: KindInt, Unit: "seconds", Min: "30", Max: "86400",
		Help: "How often an imaged host's agent reports and asks for work."},
	{Key: "imaging.nudge", Default: "true", Field: "ImagingNudge", Env: "PROV_IMAGING_NUDGE", Group: GroupImaging,
		Label: "Nudge agents when there is work", Kind: KindBool,
		Help: "Tell an agent over SSH to check in now instead of waiting for its interval."},
	{Key: "imaging.secret_prefix", Default: "secret/provenance/images", Field: "ImagingSecretPrefix", Env: "PROV_IMAGING_SECRET_PREFIX", Group: GroupImaging, Trim: "/",
		Label: "Image passphrase path", Kind: KindString, Pattern: prefixPattern,
		Help: "Where disk-encryption passphrases for built images are kept in the external secrets manager."},

	// Maintenance
	{Key: "retention.activity", Default: "0s", Field: "ActivityRetention", Env: "PROV_ACTIVITY_RETENTION", Group: GroupRetention,
		Label: "Keep activity history for", Kind: KindDuration, Min: "168h", Max: "87600h", ZeroMeans: "keep forever",
		Help: "SSH sessions, file transfers, scans and their reports, playbook runs and sign-in attempts older than this are deleted daily. The audit log is not affected."},
	{Key: "updates.channel_url", Default: "", Field: "UpdateChannelURL", Env: "PROV_UPDATE_CHANNEL_URL", Group: GroupUpdates,
		Label: "Update channel URL", Kind: KindURL,
		Help: "Where Check for updates looks, e.g. https://repo.example.com/provenance/channel.json. Releases are only installed if signed by a key in PROV_RELEASE_TRUST_KEYS."},
	{Key: "log.level", Default: "info", Field: "LogLevel", Env: "PROV_LOG_LEVEL", Group: GroupDiagnostics,
		Label: "Log level", Kind: KindEnum, Options: []string{"debug", "info", "warn", "error"},
		Help: "The backend's log detail. Applies at once; debug is noisy."},

	// Security
	{Key: "security.pqc_mode", Default: "off", Field: "PQCMode", Env: "PROV_PQC_MODE", Group: GroupPQC,
		Label: "Post-quantum key exchange", Kind: KindEnum, Options: []string{"off", "prefer", "require"},
		Help: "Hybrid ML-KEM key exchange for Provenance's SSH connections, the jump host and the OpenVPN overlay. " +
			"Prefer uses it wherever the other end supports it and falls back to classical. Require refuses any " +
			"host or jump host that cannot use it, which takes hosts older than OpenSSH 9.9 offline; check the " +
			"readiness list before choosing it. Each host's own sshd and overlay key are set per host."},
}

// SettingDefByKey returns the definition for a key.
func SettingDefByKey(key string) (SettingDef, bool) {
	for _, d := range SettingDefs {
		if d.Key == key {
			return d, true
		}
	}
	return SettingDef{}, false
}

// Parse turns a setting's text into its typed value, enforcing its bounds.
func (d SettingDef) Parse(text string) (any, error) {
	text = strings.TrimSpace(text)
	if d.Trim != "" {
		text = strings.Trim(text, d.Trim)
	}
	switch d.Kind {
	case KindDuration:
		v, err := time.ParseDuration(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a duration (examples: 90s, 15m, 12h)", d.Label, text)
		}
		if v == 0 && d.ZeroMeans != "" {
			return v, nil
		}
		if lo, _ := time.ParseDuration(d.Min); d.Min != "" && v < lo {
			return nil, fmt.Errorf("%s: must be at least %s%s", d.Label, d.Min, d.zeroHint())
		}
		if hi, _ := time.ParseDuration(d.Max); d.Max != "" && v > hi {
			return nil, fmt.Errorf("%s: must be at most %s", d.Label, d.Max)
		}
		return v, nil
	case KindInt:
		// An int field is parsed at 32 bits, so the conversion below cannot
		// overflow whatever the platform's int is; only the upload limit is int64.
		isInt := d.fieldType() == reflect.TypeOf(int(0))
		bits := 64
		if isInt {
			bits = 32
		}
		n, err := strconv.ParseInt(text, 10, bits)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a whole number in range", d.Label, text)
		}
		if err := d.inRange(n); err != nil {
			return nil, err
		}
		if isInt {
			return int(n), nil
		}
		return n, nil
	case KindBool:
		b, err := strconv.ParseBool(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not true or false", d.Label, text)
		}
		return b, nil
	case KindString, KindSecret:
		if strings.ContainsAny(text, "\r\n\x00") {
			return nil, fmt.Errorf("%s: must be a single line", d.Label)
		}
		if d.Pattern != "" && text != "" && !regexp.MustCompile(d.Pattern).MatchString(text) {
			return nil, fmt.Errorf("%s: %q is not allowed here", d.Label, text)
		}
		if len(text) > 4096 {
			return nil, fmt.Errorf("%s: too long", d.Label)
		}
		return text, nil
	case KindURL:
		if text == "" {
			return "", nil
		}
		u, err := url.Parse(text)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return nil, fmt.Errorf("%s: %q is not an http or https URL", d.Label, text)
		}
		return text, nil
	case KindIntList:
		var out []int
		for _, p := range splitList(text) {
			n, err := strconv.ParseInt(p, 10, 32) // ports: 32 bits is ample, and int(n) cannot overflow
			if err != nil {
				return nil, fmt.Errorf("%s: %q is not a whole number in range", d.Label, p)
			}
			if err := d.inRange(n); err != nil {
				return nil, err
			}
			out = append(out, int(n))
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%s: give at least one", d.Label)
		}
		return out, nil
	case KindStringList:
		var out []string // nil when empty, as Load's splitList gives
		for _, p := range splitList(text) {
			if d.Pattern != "" && !regexp.MustCompile(d.Pattern).MatchString(p) {
				return nil, fmt.Errorf("%s: %q is not allowed here", d.Label, p)
			}
			out = append(out, p)
		}
		return out, nil
	case KindEnum:
		v := strings.ToLower(text)
		for _, o := range d.Options {
			if v == o {
				return v, nil
			}
		}
		return nil, fmt.Errorf("%s: must be one of %s", d.Label, strings.Join(d.Options, ", "))
	}
	return nil, fmt.Errorf("%s: unknown kind %q", d.Label, d.Kind)
}

func (d SettingDef) zeroHint() string {
	if d.ZeroMeans == "" {
		return ""
	}
	return " (or 0 for " + d.ZeroMeans + ")"
}

func (d SettingDef) inRange(n int64) error {
	if n == 0 && d.ZeroMeans != "" {
		return nil
	}
	if lo, err := strconv.ParseInt(d.Min, 10, 64); err == nil && n < lo {
		return fmt.Errorf("%s: must be at least %d%s", d.Label, lo, d.zeroHint())
	}
	if hi, err := strconv.ParseInt(d.Max, 10, 64); err == nil && n > hi {
		return fmt.Errorf("%s: must be at most %d", d.Label, hi)
	}
	return nil
}

func (d SettingDef) fieldType() reflect.Type {
	f, ok := reflect.TypeOf(Tunables{}).FieldByName(d.Field)
	if !ok {
		return nil
	}
	return f.Type
}

// Format renders a typed value in the text form Parse accepts.
func (d SettingDef) Format(v any) string {
	switch x := v.(type) {
	case time.Duration:
		return formatDuration(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	case string:
		return x
	case []int:
		parts := make([]string, len(x))
		for i, n := range x {
			parts[i] = strconv.Itoa(n)
		}
		return strings.Join(parts, ",")
	case []string:
		return strings.Join(x, ",")
	}
	return fmt.Sprint(v)
}

// formatDuration drops Go's trailing zero units: 30m rather than 30m0s.
func formatDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// Get reads a setting's current value from t.
func (d SettingDef) Get(t *Tunables) any {
	return reflect.ValueOf(t).Elem().FieldByName(d.Field).Interface()
}

func (d SettingDef) set(t *Tunables, v any) {
	reflect.ValueOf(t).Elem().FieldByName(d.Field).Set(reflect.ValueOf(v))
}

// liveTunables holds the values in effect. It is a pointer on Config so that a
// Config can still be copied, and nil on a Config built by hand (tests), which
// then simply reads its own fields.
type liveTunables struct {
	cur atomic.Pointer[Tunables]
}

// Live returns the tunables in effect now. Read it at the moment a value is
// used, not once at start-up, or a change saved in Settings never reaches you.
func (c *Config) Live() *Tunables {
	if c.live != nil {
		if t := c.live.cur.Load(); t != nil {
			return t
		}
	}
	t := c.baseTunables()
	return &t
}

// baseTunables copies the environment-or-default values from Config's fields.
func (c *Config) baseTunables() Tunables {
	var t Tunables
	tv := reflect.ValueOf(&t).Elem()
	cv := reflect.ValueOf(c).Elem()
	for i := 0; i < tv.NumField(); i++ {
		tv.Field(i).Set(cv.FieldByName(tv.Type().Field(i).Name))
	}
	return t
}

// EnvValue reports the environment variable's value for a setting, if it is set.
func (d SettingDef) EnvValue() (string, bool) { return LookupEnv(d.Env) }

// ApplyStored makes stored values (key → text, secrets already opened) the ones
// in effect, over the environment-or-default base. A stored value that no longer
// parses, or a combination that fails CheckTunables, is skipped with an error
// for the caller to log: a bad row must not stop the server or poison the rest.
func (c *Config) ApplyStored(stored map[string]string) []error {
	t, errs := c.OverlayStored(stored)
	if c.live == nil {
		// A Config built by hand rather than by Load (tests). Load creates this up
		// front so that, for a real server, this assignment never races a reader.
		c.live = &liveTunables{}
	}
	c.live.cur.Store(t)
	return errs
}

// OverlayStored computes the tunables that stored would produce, without applying them.
func (c *Config) OverlayStored(stored map[string]string) (*Tunables, []error) {
	t := c.baseTunables()
	var errs []error
	for _, d := range SettingDefs {
		text, ok := stored[d.Key]
		if !ok {
			continue
		}
		v, err := d.Parse(text)
		if err != nil {
			errs = append(errs, fmt.Errorf("stored setting %s ignored: %w", d.Key, err))
			continue
		}
		d.set(&t, v)
	}
	if err := CheckTunables(&t); err != nil {
		errs = append(errs, fmt.Errorf("stored settings ignored: %w", err))
		base := c.baseTunables()
		return &base, errs
	}
	return &t, errs
}

// CheckTunables enforces the rules that span more than one setting.
func CheckTunables(t *Tunables) error {
	if t.UserCertTTL > 0 && t.CertRenewBefore >= t.UserCertTTL {
		return fmt.Errorf("renew certificates this early (%s) must be shorter than the user certificate lifetime (%s)",
			formatDuration(t.CertRenewBefore), formatDuration(t.UserCertTTL))
	}
	if t.SessionAbsoluteTTL > 0 && t.SessionIdleTTL > t.SessionAbsoluteTTL {
		return fmt.Errorf("idle sign-out (%s) cannot be longer than the maximum session length (%s)",
			formatDuration(t.SessionIdleTTL), formatDuration(t.SessionAbsoluteTTL))
	}
	return nil
}

// Candidate is OverlayStored's strict form, for a save: a value that does not
// parse, or a combination CheckTunables refuses, is an error and nothing applies.
func (c *Config) Candidate(stored map[string]string) (*Tunables, error) {
	t := c.baseTunables()
	for _, d := range SettingDefs {
		text, ok := stored[d.Key]
		if !ok {
			continue
		}
		v, err := d.Parse(text)
		if err != nil {
			return nil, err
		}
		d.set(&t, v)
	}
	if err := CheckTunables(&t); err != nil {
		return nil, err
	}
	return &t, nil
}
