// Package notify delivers outbound alerts (email / webhook) for significant
// Provenance events: host offline/recovered, pending approvals, scan findings, and
// failed playbook runs. It is configured entirely through the `notifications`
// setting and is off until an operator enables a channel. Delivery is
// best-effort: a failure is logged and never blocks the action that triggered
// it.
package notify

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/kforbus3/provenance/backend/internal/config"
	"github.com/kforbus3/provenance/backend/internal/store"
)

// Event types. Stable string keys — they also index Config.Events and appear in
// the settings UI.
const (
	EventHostOffline            = "host.offline"
	EventHostRecovered          = "host.recovered"
	EventHostOverlayDown        = "host.overlay_down"
	EventHostOverlayRestored    = "host.overlay_restored"
	EventApprovalPending        = "approval.pending"
	EventApprovalResolved       = "approval.resolved"
	EventAccessExpired          = "access.expired"
	EventScanFindings           = "scan.findings"
	EventPlaybookFailed         = "playbook.failed"
	EventScriptFailed           = "script.failed"
	EventCAKeyAging             = "ca.aging"
	EventFleetDigest            = "fleet.digest"
	EventReportScheduled        = "report.scheduled"
	EventCommandFlagged         = "command.flagged"
	EventCommandBlocked         = "command.blocked"
	EventCommandApproval        = "command.approval"
	EventCredentialRotated      = "credential.rotated"       //nolint:gosec // not a credential: notification event-type name
	EventCredentialRotateFailed = "credential.rotate_failed" //nolint:gosec // not a credential: notification event-type name
	EventRolloutHalted          = "rollout.halted"
	// The container equivalents of the two above. A halted OS-image rollout has
	// notified since imaging shipped; a halted CONTAINER rollout notified nobody,
	// and neither did a managed stack that would not deploy. Both were found the
	// same way in production -- by somebody opening the page hours later and
	// noticing a red chip.
	EventContainerRolloutHalted = "container.rollout.halted"
	EventStackDeployFailed      = "container.stack.failed"
	// A container a rollout updated has started logging error traces. The soak
	// re-check sees running/healthy/restarts; a container that is up and failing
	// every request it gets passes it, and on 2026-10-04 one did for hours while
	// every dashboard said healthy. Raised once per container by the post-rollout
	// watch, which tails its logs for a day after the update.
	EventContainerRolloutRegression = "container.rollout.regression"
	// Scheduled scans and CVE-database refreshes that did not work. A scheduled
	// vulnerability scan lost a host one night and the only trace by morning was a
	// line in the backend log: the failed record had been cleared and the schedule
	// said "started".
	EventScheduleFailed = "schedule.failed"
	// A network scan found a port answering that the previous scan of the same
	// address did not, or a critical/high network finding. "Something new is
	// listening" is often the most useful thing a network scan can say, and nobody
	// reads a scan history page to find it.
	EventNetExposure = "netscan.exposure"
	// States rather than events, raised by the condition-alert evaluator (package
	// alerts) when one starts, escalates, stays critical for a day, or clears.
	// The dashboard has shown "disk almost full" and "disk filling up" for a long
	// time, and the Containers page lists crash loops -- but nothing sent either
	// anywhere, so a disk filled on a host nobody had open.
	EventHostDisk           = "host.disk"
	EventContainerUnhealthy = "container.unhealthy"
	// A host has waited more than a week for a reboot that would apply an installed
	// kernel or core library. Until then it runs the old code -- with every
	// vulnerability the update fixed -- while its pending-update count says zero.
	EventHostRebootPending = "host.reboot_pending"
	// A package mirror the fleet installs from is serving older versions than the
	// official archive -- past a night's sync -- or cannot be compared with it.
	// Every pending-update count is read from that mirror, so a stale one makes
	// the fleet look patched.
	EventAptMirrorStale = "apt.mirror_stale"
	// A security tool on a host (file scanner, honeypot) reported something new.
	EventSecurityDetection = "security.detection"
	// Backups are not reaching the machine they are copied to, so the only copies
	// share a disk with the database they protect.
	EventBackupCopyFailed = "backup.offsite_failed"
	// A VM's Proxmox backups are older than its backup job's schedule allows, or
	// Provenance cannot read Proxmox at all.
	EventProxmoxBackupOverdue = "proxmox.backup_overdue"
	EventProxmoxUnreachable   = "proxmox.unreachable"
)

// AllEventTypes is the catalogue surfaced in the settings UI (key + label). The
// routing configured here controls delivery; for events that concern a specific
// user (resolution, expiry), enabling the Email route also emails that user
// directly at their profile address (see Event.Recipient).
var AllEventTypes = []struct{ Key, Label string }{
	{EventHostOffline, "Host went offline"},
	{EventHostRecovered, "Host recovered"},
	{EventHostOverlayDown, "Host overlay tunnel down (reachable via fallback)"},
	{EventHostOverlayRestored, "Host overlay tunnel restored"},
	{EventApprovalPending, "Access request pending approval"},
	{EventApprovalResolved, "Access request approved or denied"},
	{EventAccessExpired, "Just-in-time access expired"},
	{EventScanFindings, "Security scan found failures"},
	{EventPlaybookFailed, "Playbook run failed"},
	{EventScriptFailed, "PowerShell script run failed"},
	{EventCAKeyAging, "CA key due for rotation"},
	{EventFleetDigest, "Scheduled fleet-health digest"},
	{EventReportScheduled, "Scheduled compliance report"},
	{EventCommandFlagged, "Privileged command flagged"},
	{EventCommandBlocked, "Command blocked by policy"},
	{EventCommandApproval, "Command awaiting approval"},
	{EventCredentialRotated, "Vault credential auto-rotated"},
	{EventCredentialRotateFailed, "Vault credential auto-rotation failed"},
	{EventRolloutHalted, "OS update rollout halted on its failure budget"},
	{EventContainerRolloutHalted, "Container update rollout halted on its failure budget"},
	{EventStackDeployFailed, "Managed stack failed to deploy"},
	{EventContainerRolloutRegression, "Container logged error traces after an update"},
	{EventScheduleFailed, "Scheduled scan or CVE-database refresh failed"},
	{EventNetExposure, "Network scan found a new open port or a serious exposure"},
	{EventHostDisk, "Host disk low or filling up (and when it clears)"},
	{EventContainerUnhealthy, "Container crash-looping or failing its healthcheck (and when it recovers)"},
	{EventHostRebootPending, "Host has waited over a week for a reboot to apply installed updates"},
	{EventAptMirrorStale, "Package mirror behind the official archive, or failing to compare"},
	{EventSecurityDetection, "Security detection on a host: a suspicious file, or a honeypot touched"},
	{EventBackupCopyFailed, "Backups not reaching their off-box copy target"},
	{EventProxmoxBackupOverdue, "Proxmox VM backup overdue for its backup job"},
	{EventProxmoxUnreachable, "Provenance cannot read Proxmox (sync failing)"},
}

const settingKey = "notifications"

// Severity is used to colour/shape outbound messages.
type Severity string

const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

// Event is a single notifiable occurrence.
type Event struct {
	Type     string
	Severity Severity
	Title    string
	Body     string
	// DedupeKey throttles repeats of the "same" event (e.g. a flapping host);
	// empty means no per-event throttling beyond the type.
	DedupeKey string
	// Recipient, when set, is a direct email address the event also goes to (the
	// user it concerns, e.g. an approval requester). It is delivered when the event
	// is routed to email — the same gate as the admin distribution — so disabling
	// the event's email route silences both.
	Recipient string
	// Attachments are files delivered with the event. They are attached to email
	// (multipart/mixed); the webhook channel ignores them (it sends the Body only).
	Attachments []Attachment
}

// Attachment is a file delivered alongside an email event.
type Attachment struct {
	Filename    string
	ContentType string // e.g. "text/csv"; defaults to application/octet-stream
	Data        []byte
}

// EmailConfig configures a generic SMTP relay (any provider).
type EmailConfig struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	// Password is write-only from the API: callers send a plaintext value to
	// set it; it is stored encrypted in PasswordEnc and never returned.
	Password    string `json:"password,omitempty"`
	PasswordEnc string `json:"passwordEnc,omitempty"`
	From        string `json:"from"`
	To          string `json:"to"`
	Security    string `json:"security"` // starttls | tls | none
}

// WebhookConfig posts a JSON payload to a URL. Format shapes the body for
// common receivers.
type WebhookConfig struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
	Format  string `json:"format"` // json | slack | discord | teams
}

// PagerDutyConfig pages via the Events API v2. It is severity-gated (not
// per-event): every event at or above MinSeverity triggers an incident, which is
// how on-call tooling is normally driven. The routing key is stored encrypted.
type PagerDutyConfig struct {
	Enabled       bool     `json:"enabled"`
	RoutingKey    string   `json:"routingKey,omitempty"` // write-only input
	RoutingKeyEnc string   `json:"routingKeyEnc,omitempty"`
	MinSeverity   Severity `json:"minSeverity"` // info|warning|error (default warning)
}

// OpsgenieConfig raises alerts via the Opsgenie Alerts API, severity-gated like
// PagerDuty. The API key is stored encrypted; Region selects the US or EU host.
type OpsgenieConfig struct {
	Enabled     bool     `json:"enabled"`
	APIKey      string   `json:"apiKey,omitempty"` // write-only input
	APIKeyEnc   string   `json:"apiKeyEnc,omitempty"`
	Region      string   `json:"region"` // us | eu
	MinSeverity Severity `json:"minSeverity"`
}

// Route says which channels an event type goes to.
type Route struct {
	Email   bool `json:"email"`
	Webhook bool `json:"webhook"`
}

// Config is the persisted notification configuration.
type Config struct {
	Email           EmailConfig      `json:"email"`
	Webhook         WebhookConfig    `json:"webhook"`
	PagerDuty       PagerDutyConfig  `json:"pagerduty"`
	Opsgenie        OpsgenieConfig   `json:"opsgenie"`
	Events          map[string]Route `json:"events"`
	ThrottleMinutes int              `json:"throttleMinutes"`
}

// severityRank orders severities for the incident-channel minimum-severity gate.
func severityRank(s Severity) int {
	switch s {
	case SeverityError:
		return 2
	case SeverityWarning:
		return 1
	default:
		return 0
	}
}

// meetsMinSeverity reports whether ev is at least as severe as min (empty min
// defaults to warning, so info-level events don't page by default).
func meetsMinSeverity(ev, min Severity) bool {
	if min == "" {
		min = SeverityWarning
	}
	return severityRank(ev) >= severityRank(min)
}

// Service loads config from settings and dispatches events.
type Service struct {
	store *store.Store
	cfg   *config.Config
	log   *slog.Logger

	mu       sync.Mutex
	lastSent map[string]time.Time // dedupe key -> last delivery
}

func New(st *store.Store, cfg *config.Config, log *slog.Logger) *Service {
	return &Service{store: st, cfg: cfg, log: log, lastSent: map[string]time.Time{}}
}

// LoadConfig returns the stored config (zero value if unset).
func (s *Service) LoadConfig(ctx context.Context) (*Config, error) {
	raw, err := s.store.GetSetting(ctx, settingKey)
	if err != nil || len(raw) == 0 {
		return &Config{Events: map[string]Route{}}, nil
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return &Config{Events: map[string]Route{}}, nil
	}
	if c.Events == nil {
		c.Events = map[string]Route{}
	}
	return &c, nil
}

// Notify dispatches an event to whatever channels its type is routed to. It is
// safe to call from request handlers and goroutines; errors are logged only.
func (s *Service) Notify(ctx context.Context, ev Event) {
	cfg, err := s.LoadConfig(ctx)
	if err != nil {
		return
	}
	s.deliver(ctx, cfg, ev)
}

// WouldDeliver reports whether an event like ev would reach at least one channel
// under the current configuration -- the same gates Notify applies, without
// sending anything or touching the throttle. The condition-alert evaluator uses
// it so that a condition is only recorded as announced when the announcement
// could actually go somewhere: otherwise routing an event AFTER a disk filled
// would never mention that disk, because it was "already notified" into a void.
func (s *Service) WouldDeliver(ctx context.Context, ev Event) bool {
	cfg, err := s.LoadConfig(ctx)
	if err != nil {
		return false
	}
	return wouldDeliver(cfg, ev)
}

func wouldDeliver(cfg *Config, ev Event) bool {
	route := cfg.Events[ev.Type]
	return (route.Email && cfg.Email.Enabled) ||
		(route.Webhook && cfg.Webhook.Enabled) ||
		(cfg.PagerDuty.Enabled && meetsMinSeverity(ev.Severity, cfg.PagerDuty.MinSeverity)) ||
		(cfg.Opsgenie.Enabled && meetsMinSeverity(ev.Severity, cfg.Opsgenie.MinSeverity))
}

func (s *Service) deliver(ctx context.Context, cfg *Config, ev Event) {
	route := cfg.Events[ev.Type]
	adminEmail := route.Email && cfg.Email.Enabled
	adminWebhook := route.Webhook && cfg.Webhook.Enabled
	// A direct recipient is emailed only when this event is routed to email — same
	// gate as the admin distribution, so disabling the event silences both.
	directEmail := ev.Recipient != "" && route.Email && cfg.Email.Enabled
	// Incident channels are severity-gated rather than per-event: they fire on any
	// event at or above their minimum severity.
	pageDuty := cfg.PagerDuty.Enabled && meetsMinSeverity(ev.Severity, cfg.PagerDuty.MinSeverity)
	pageOpsgenie := cfg.Opsgenie.Enabled && meetsMinSeverity(ev.Severity, cfg.Opsgenie.MinSeverity)
	if !adminEmail && !adminWebhook && !directEmail && !pageDuty && !pageOpsgenie {
		return
	}
	if !s.allow(ev, cfg) {
		return
	}
	if adminEmail {
		if err := s.sendEmail(ctx, cfg, ev, ""); err != nil {
			s.log.Warn("notify email failed", "event", ev.Type, "err", err)
		}
	}
	if directEmail {
		if err := s.sendEmail(ctx, cfg, ev, ev.Recipient); err != nil {
			s.log.Warn("notify recipient email failed", "event", ev.Type, "err", err)
		}
	}
	if adminWebhook {
		if err := s.sendWebhook(ctx, cfg, ev); err != nil {
			s.log.Warn("notify webhook failed", "event", ev.Type, "err", err)
		}
	}
	if pageDuty {
		if err := s.sendPagerDuty(ctx, cfg, ev); err != nil {
			s.log.Warn("notify pagerduty failed", "event", ev.Type, "err", err)
		}
	}
	if pageOpsgenie {
		if err := s.sendOpsgenie(ctx, cfg, ev); err != nil {
			s.log.Warn("notify opsgenie failed", "event", ev.Type, "err", err)
		}
	}
}

// allow applies per-event throttling so repeats (e.g. a flapping host) don't
// spam. Default 5 minutes; configurable.
func (s *Service) allow(ev Event, cfg *Config) bool {
	if ev.DedupeKey == "" {
		return true
	}
	window := time.Duration(cfg.ThrottleMinutes) * time.Minute
	if window <= 0 {
		window = 5 * time.Minute
	}
	key := ev.Type + "|" + ev.DedupeKey
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.lastSent[key]; ok && time.Since(last) < window {
		return false
	}
	s.lastSent[key] = time.Now()
	return true
}
