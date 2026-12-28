// Package menu decides which optional sections of the side menu are shown.
//
// The menu used to list everything Provenance can do, 34 entries, most of them
// for features a given install never uses. Now it shows the core entries every
// install needs, and an administrator turns the rest on in Settings → General →
// Side menu. The choices are stored as the "features" setting: one boolean per
// optional section. A section with no saved choice is hidden.
//
// An install that has never saved choices gets them chosen once, at start-up,
// from what it already uses (SeedChoices): a new install starts with the core
// menu, and an upgraded one keeps every section it has data in.
//
// Hiding a section hides its menu entry, nothing more. The page still opens from
// a link (an alert email, a bookmark), and its permissions are unchanged.
package menu

import (
	"encoding/json"
	"fmt"
	"sort"
)

// SettingKey is the settings row holding the choices: {"proxmox": true, ...}.
const SettingKey = "features"

// Section is one optional menu entry.
type Section struct {
	Key   string `json:"key"`   // also the frontend nav item's `feature`
	Label string `json:"label"` // as it appears in the menu
	Group string `json:"group"` // the menu heading it appears under
	Help  string `json:"help"`
}

// Core lists the entries every install shows, permissions permitting. They are
// here for the Settings card and the docs; the frontend draws them regardless.
var Core = []string{
	"Dashboard", "Hosts", "Containers", "Terminals", "Automation", "Vulnerabilities", "Detections",
	"Users", "Audit", "Health", "Settings", "My Account", "Help",
}

// Sections is every optional entry, in menu order.
var Sections = []Section{
	{"proxmox", "Proxmox", "Access", "The hypervisor's view of every VM, its disks and backups, including VMs that cannot be enrolled."},
	{"databases", "Databases", "Access", "Brokered database connections with recorded queries."},
	{"kubernetes", "Kubernetes", "Access", "Clusters, the embedded cluster console and kubeconfig downloads."},
	{"logs", "Logs", "Access", "Search the logs the fleet sends to the Aldgate collector."},
	{"sessions", "Session Replay", "Access", "Play back recorded terminal and desktop sessions."},
	{"schedules", "Schedules", "Automation", "Run playbooks, scans and updates on a timetable."},
	{"jobs", "Jobs", "Automation", "The history of background jobs. System Health already shows their state."},
	{"imaging", "Imaging", "Provisioning", "Build OS images, provision machines over PXE and roll out image updates. Needs the image builder."},
	{"enrollment", "Enrollment", "Provisioning", "The history of host enrollments, step by step. Hosts are enrolled from the Hosts page."},
	{"network-exposure", "Network exposure", "Security", "Port and vulnerability scans of addresses and ranges, enrolled or not."},
	{"credentials", "Credentials", "Security", "The credential vault: stored passwords, keys and their rotation."},
	{"certificates", "Certificates", "Security", "The SSH certificate authority, issued certificates and rotation."},
	{"lifecycle", "Expiry & Rotation", "Security", "Everything that expires or is due to rotate, in one list."},
	{"roles", "Roles", "Identity & Policy", "Custom roles beyond the four built-in ones."},
	{"groups", "Groups", "Identity & Policy", "Groups of users, for host access and role mapping."},
	{"service-accounts", "Service Accounts", "Identity & Policy", "Non-human accounts and their API tokens."},
	{"access-policies", "Access Policies", "Identity & Policy", "Conditions on access: approvals, time windows, just-in-time access."},
	{"command-control", "Command Control", "Identity & Policy", "Commands that are flagged, blocked or need approval in terminals."},
	{"reports", "Reports", "Compliance", "Compliance and access reports, on demand or on a schedule."},
	{"behavior", "Behavior", "Compliance", "Unusual user behaviour, compared with each user's own history."},
	{"access-reviews", "Access Reviews", "Compliance", "Periodic reviews of who can reach what."},
	{"disaster-recovery", "Disaster Recovery", "System", "A standby instance and failover."},
	{"approvals", "Approvals", "", "Access requests and commands waiting for someone to approve them."},
}

// Known reports whether key names an optional section.
func Known(key string) bool {
	for _, s := range Sections {
		if s.Key == key {
			return true
		}
	}
	return false
}

// Shown returns, for every optional section, whether the menu shows it: only
// when chosen. The result carries every key, so the frontend never mistakes a
// missing one for "this backend does not know".
func Shown(choices map[string]bool) map[string]bool {
	out := make(map[string]bool, len(Sections))
	for _, s := range Sections {
		out[s.Key] = choices[s.Key]
	}
	return out
}

// Parse reads stored or submitted choices, refusing unknown sections and
// anything but true/false, so a typo cannot quietly hide nothing.
func Parse(raw json.RawMessage) (map[string]bool, error) {
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("the side menu choices must be an object of true/false values")
	}
	out := make(map[string]bool, len(in))
	var unknown []string
	for k, v := range in {
		if !Known(k) {
			unknown = append(unknown, k)
			continue
		}
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("side menu choice %q must be true or false", k)
		}
		out[k] = b
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown side menu section(s): %v", unknown)
	}
	return out, nil
}

// SeedChoices is the first choice for an install that has never saved one:
// each section on when the install already uses it. inUse comes from the data
// each feature keeps (store.MenuUsage) plus what configuration says (a log
// collector, an image builder). Sections with no such signal start hidden.
func SeedChoices(inUse map[string]bool) map[string]bool {
	out := make(map[string]bool, len(Sections))
	for _, s := range Sections {
		out[s.Key] = inUse[s.Key]
	}
	return out
}
