package proxmox

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// What a read-only token can see of backups.
//
// Proxmox lists a backup archive only to a caller holding Datastore.AllocateSpace
// on its storage AND VM.Backup on its VM, and a VM disk volume only with
// VM.Config.Disk (PVE::Storage::check_volume_access). Those are write
// privileges, and the PVEAuditor role this integration asks for has none of
// them, so a storage listing silently comes back empty: every VM read as "never
// backed up" and every one raised an alert, while the backups sat on the NAS.
//
// The backup jobs' task logs say the same thing to anyone with Sys.Audit, which
// PVEAuditor has: "Starting Backup of VM 101", "Finished Backup of VM 101",
// "Backup finished at 2026-12-06 01:35:05", or "ERROR: Backup of VM 102 failed".
// That is where last backups come from now, merged with archive listings when
// the token can see them. Orphaned archives and disks can only be listed with
// the extra privileges, and the snapshot says when they could not be.

// pvePerms is the caller's effective privileges, by ACL path.
type pvePerms map[string]map[string]any

// has reports whether priv applies at path: set there or on an ancestor.
func (p pvePerms) has(path, priv string) bool {
	for {
		if privs, ok := p[path]; ok {
			if v, ok := privs[priv]; ok && v != nil && v != false && v != 0.0 {
				return true
			}
		}
		if path == "/" || path == "" {
			return false
		}
		i := strings.LastIndex(path, "/")
		if i <= 0 {
			path = "/"
		} else {
			path = path[:i]
		}
	}
}

// visibility is what the token may list, given its privileges.
func visibility(p pvePerms, backupStorages, diskStorages []string) (archives, disks bool) {
	archives = len(backupStorages) > 0 && p.has("/vms", "VM.Backup")
	for _, sid := range backupStorages {
		if !p.has("/storage/"+sid, "Datastore.AllocateSpace") {
			archives = false
		}
	}
	disks = len(diskStorages) > 0 && p.has("/vms", "VM.Config.Disk")
	for _, sid := range diskStorages {
		if !p.has("/storage/"+sid, "Datastore.Audit") {
			disks = false
		}
	}
	return archives, disks
}

type apiTask struct {
	UPID      string `json:"upid"`
	Status    string `json:"status"`
	StartTime int64  `json:"starttime"`
	EndTime   int64  `json:"endtime"`
}

type apiLogLine struct {
	N int    `json:"n"`
	T string `json:"t"`
}

// backupRun is one VM's outcome in one backup task.
type backupRun struct {
	OK  bool
	At  time.Time
	Err string
}

var (
	reStarting = regexp.MustCompile(`Starting Backup of VM (\d+)\b`)
	reFinished = regexp.MustCompile(`Finished Backup of VM (\d+)\b`)
	reDoneAt   = regexp.MustCompile(`Backup finished at (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})`)
	reFailed   = regexp.MustCompile(`ERROR: Backup of VM (\d+) failed - (.*)`)
)

// parseVzdumpLog reads one vzdump task log. Times in the log are the node's
// local time (loc). A VM whose log has no "Backup finished at" line takes the
// task's end time.
func parseVzdumpLog(lines []apiLogLine, loc *time.Location, taskEnd time.Time) map[int]backupRun {
	out := map[int]backupRun{}
	cur := 0
	finished := map[int]bool{}
	for _, l := range lines {
		t := l.T
		if m := reStarting.FindStringSubmatch(t); m != nil {
			cur, _ = strconv.Atoi(m[1])
			continue
		}
		if m := reFinished.FindStringSubmatch(t); m != nil {
			id, _ := strconv.Atoi(m[1])
			finished[id] = true
			out[id] = backupRun{OK: true, At: taskEnd}
			continue
		}
		if m := reDoneAt.FindStringSubmatch(t); m != nil && cur != 0 && finished[cur] {
			if at, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], loc); err == nil {
				out[cur] = backupRun{OK: true, At: at.UTC()}
			}
			continue
		}
		if m := reFailed.FindStringSubmatch(t); m != nil {
			id, _ := strconv.Atoi(m[1])
			if !finished[id] {
				msg := strings.TrimSpace(m[2])
				if len(msg) > 200 {
					msg = msg[:200]
				}
				out[id] = backupRun{OK: false, At: taskEnd, Err: msg}
			}
		}
	}
	return out
}

// backupHistory is each VM's newest successful backup and newest failure.
type backupHistory struct {
	lastOK   map[int]time.Time
	lastFail map[int]backupRun
}

// maxTaskLogs bounds how many backup runs are read: twelve weekly runs is three
// months, and one log is a few hundred lines per VM.
const maxTaskLogs = 12

// readBackupHistory reads the newest vzdump tasks on node until every VM in want
// has a success, or maxTaskLogs logs have been read.
func readBackupHistory(ctx context.Context, c *client, node string, want map[int]bool) (backupHistory, error) {
	h := backupHistory{lastOK: map[int]time.Time{}, lastFail: map[int]backupRun{}}
	loc := time.UTC
	var tm struct {
		Timezone  string `json:"timezone"`
		LocalTime int64  `json:"localtime"`
		Time      int64  `json:"time"`
	}
	if err := c.get(ctx, fmt.Sprintf("/nodes/%s/time", node), &tm); err == nil {
		if l, lerr := time.LoadLocation(tm.Timezone); lerr == nil && tm.Timezone != "" {
			loc = l
		} else if tm.LocalTime != 0 {
			loc = time.FixedZone("node", int(tm.LocalTime-tm.Time))
		}
	}
	var tasks []apiTask
	if err := c.get(ctx, fmt.Sprintf("/nodes/%s/tasks?typefilter=vzdump&source=all&limit=60", node), &tasks); err != nil {
		return h, err
	}
	read := 0
	for _, task := range tasks {
		if task.EndTime == 0 {
			continue // still running
		}
		if read >= maxTaskLogs || covered(want, h.lastOK) {
			break
		}
		var lines []apiLogLine
		if err := c.get(ctx, fmt.Sprintf("/nodes/%s/tasks/%s/log?limit=100000", node, url.PathEscape(task.UPID)), &lines); err != nil {
			return h, err
		}
		read++
		for id, r := range parseVzdumpLog(lines, loc, time.Unix(task.EndTime, 0).UTC()) {
			if r.OK {
				if r.At.After(h.lastOK[id]) {
					h.lastOK[id] = r.At
				}
			} else if f, ok := h.lastFail[id]; !ok || r.At.After(f.At) {
				h.lastFail[id] = r
			}
		}
	}
	return h, nil
}

func covered(want map[int]bool, ok map[int]time.Time) bool {
	for id := range want {
		if _, done := ok[id]; !done {
			return false
		}
	}
	return true
}
