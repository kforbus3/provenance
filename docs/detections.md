# Provenance — Detections

**Security → Detections** shows what security tools running on your hosts found: files that match known malware, system programs that no longer match the package that installed them, and anything that touched a honeypot. It needs the **Host.Scan** permission.

Provenance does not scan files itself. A tool on the host writes a report, and the monitor reads it over the SSH connection it already makes to every host about every 30 seconds. No host holds a credential for Provenance, and a finding always belongs to the host it was read from.

## Working through detections

| State | Meaning |
|---|---|
| **Open** | New, or back again. |
| **Acknowledged** | Somebody is looking at it. |
| **Resolved** | Dealt with. It opens again if it is still there at the next report, or if it happens again. A file that has been removed resolves by itself. |
| **Ignored** | Known and harmless. It never opens again. |

Each change can carry a note and is written to the audit log. The bar at the top says which hosts are being checked and warns when a tool has failed or stopped reporting.

New detections of medium severity or higher send the **Security detection on a host** notification: one message per report, however many findings it holds. Maintenance windows do not silence it.

## The file scanner

`deploy/detections/filescan.py` keeps an inventory of a host's executables, libraries and scripts, and checks each one with [YARA](https://virustotal.github.io/yara/) and the [YARA Forge](https://yarahq.github.io/) core rules. New and changed files are scanned on the next run, and everything is scanned again when the rules change, so malware that was unknown when it arrived is still found later. Nothing leaves the host.

`deploy/detections/install-filescan.yml` installs it on Debian and Ubuntu with a daily timer. Add it under **Automation** and run it on the hosts you want covered. On a host:

- `/etc/provenance-filescan/exclude` lists directories to skip, one per line.
- `/etc/provenance-filescan/rules.d/*.yar` adds your own rules at the next rule update.
- `/var/lib/provenance/filescan/vault/` keeps copies of flagged files, named by SHA-256 and readable only by root.

Network shares, container views and files over 64 MB are not scanned. A match on an unchanged file from an installed package is reported as low severity, and so is an identical copy elsewhere, such as in a container image. A copy in a temporary directory keeps its severity.

## Honeypots

`deploy/detections/honeypot-report.py` turns an [OpenCanary](https://github.com/thinkst/opencanary) log into a report, grouped by source address and service. Run OpenCanary on a machine that does nothing else, so that any connection to it is worth knowing about.

## Reporting from your own tool

Write `/var/lib/provenance/detections/<source>.json`, readable by the account Provenance logs in with. Write a temporary file and rename it, so a half-written report is never read.

```json
{
  "schema": 1,
  "source": "mytool",
  "mode": "snapshot",
  "generatedAt": "2026-01-02T03:04:05Z",
  "maxAgeSeconds": 172800,
  "error": "",
  "stats": { "files watched": "1200" },
  "detections": [
    {
      "id": "stable-id-for-this-finding",
      "severity": "high",
      "title": "What was found",
      "subject": "/path/or/address",
      "detail": "Why it matters",
      "count": 1,
      "firstSeen": "2026-01-02T03:04:05Z",
      "lastSeen": "2026-01-02T03:04:05Z",
      "attrs": { "sha256": "..." }
    }
  ]
}
```

- **mode**: `snapshot` means the list is everything that is wrong right now, so a finding missing from the next report is resolved. `events` means the list is things that happened, and they stay until somebody deals with them.
- **severity**: `critical`, `high`, `medium`, `low` or `info`.
- **maxAgeSeconds**: Provenance marks the tool overdue when its report is older than this.
- A report is read again only when `generatedAt` changes. Limits: 1 MB and 500 detections per report, 8 reports per host.
