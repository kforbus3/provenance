import { useEffect, useState } from "react";
import {
  Alert, Box, Button, Chip, FormControlLabel, LinearProgress, Paper, Stack, Switch, Table, TableBody,
  TableCell, TableHead, TableRow, TextField, Tooltip, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  getProxmox, saveProxmoxSettings, syncProxmox, type ProxmoxGuest, type ProxmoxSettings,
} from "../api/proxmox";
import { formatDateTime } from "../lib/datetime";

const GiB = 1 << 30;
const fmtBytes = (n: number) => (n >= GiB ? `${(n / GiB).toFixed(1)} GiB` : `${(n / (1 << 20)).toFixed(0)} MiB`);

// Weekly when the schedule names a weekday, daily otherwise -- the backend's
// BackupInterval, so the page and the alert agree on "overdue".
function backupInterval(schedule: string): number {
  const s = schedule.toLowerCase();
  const day = 24 * 3_600_000;
  if (["mon", "tue", "wed", "thu", "fri", "sat", "sun"].some((d) => s.includes(d))) {
    return s.includes("..") || (s.match(/,/g)?.length ?? 0) >= 2 ? day : 7 * day;
  }
  return day;
}

function tightest(g: ProxmoxGuest) {
  let best: { mount: string; usedPct: number; total: number } | null = null;
  for (const f of g.filesystems ?? []) {
    const usedPct = f.total > 0 ? (100 * f.used) / f.total : 0;
    if (!best || usedPct > best.usedPct) best = { mount: f.mount, usedPct, total: f.total };
  }
  return best;
}

function DiskCell({ g }: { g: ProxmoxGuest }) {
  const t = tightest(g);
  if (!t) {
    return (
      <Typography variant="caption" color="text.secondary">
        {g.status !== "running" ? "—" : g.agentError ? <Tooltip title={g.agentError}><span>no guest agent</span></Tooltip> : "—"}
      </Typography>
    );
  }
  const color = t.usedPct >= 95 ? "error" : t.usedPct >= 85 ? "warning" : "primary";
  return (
    <Tooltip title={(g.filesystems ?? []).map((f) => `${f.mount}: ${fmtBytes(f.used)} of ${fmtBytes(f.total)}`).join(" · ")}>
      <Box sx={{ minWidth: 140 }}>
        <Typography variant="caption">{t.mount} · {t.usedPct.toFixed(0)}% of {fmtBytes(t.total)}</Typography>
        <LinearProgress variant="determinate" value={Math.min(100, t.usedPct)} color={color} />
      </Box>
    </Tooltip>
  );
}

function BackupCell({ g, known }: { g: ProxmoxGuest; known: boolean }) {
  if (!g.backupJob) {
    return <Chip size="small" variant="outlined" label={g.backups ? `${g.backups} backups, no job` : "no backup job"} />;
  }
  const failed = g.backupFailedAt && (
    <Tooltip title={`${formatDateTime(g.backupFailedAt)}: ${g.backupError ?? "failed"}`}>
      <Chip size="small" color="error" label="last backup failed" sx={{ ml: 0.5 }} />
    </Tooltip>
  );
  if (!g.lastBackupAt) {
    // Unknown is not "never": with nothing readable the token cannot tell.
    if (!known) {
      return (
        <Tooltip title="This token can read neither the backup jobs' logs nor the archives">
          <Chip size="small" variant="outlined" label="unknown" />
        </Tooltip>
      );
    }
    return <>{<Chip size="small" color="warning" label="never backed up" />}{failed}</>;
  }
  const age = Date.now() - new Date(g.lastBackupAt).getTime();
  const overdue = age > backupInterval(g.backupJob) + 24 * 3_600_000;
  const kept = g.backups ? ` · ${g.backups} kept${g.backupBytes ? ` · ${fmtBytes(g.backupBytes)}` : ""}` : "";
  return (
    <Tooltip title={`Job: ${g.backupJob}${kept}`}>
      <span>
        <Typography variant="caption" color={overdue ? "error" : "text.primary"}>
          {formatDateTime(g.lastBackupAt)}{overdue ? " — overdue" : ""}
        </Typography>
        {failed}
      </span>
    </Tooltip>
  );
}

function SetupCard({ settings, onSaved }: { settings: ProxmoxSettings; onSaved: () => void }) {
  const [draft, setDraft] = useState({ enabled: settings.enabled || !settings.apiUrl, apiUrl: settings.apiUrl,
    tokenId: settings.tokenId, caCert: settings.caCert ?? "", tokenSecret: "" });
  const save = useMutation({
    mutationFn: () => saveProxmoxSettings({ ...draft, tokenSecret: draft.tokenSecret || undefined }),
    onSuccess: () => { setDraft({ ...draft, tokenSecret: "" }); onSaved(); },
  });
  const err = (e: unknown) => (e as { response?: { data?: { error?: string } } })?.response?.data?.error ?? "Failed.";
  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 2 }}>
      <Typography variant="h6">Connection</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
        Read-only: an API token with the <code>PVEAuditor</code> role can list guests, read their filesystems through
        the guest agent, and list backups — and cannot change anything. On a node, as root:
      </Typography>
      <Box component="pre" sx={{ fontSize: 12, bgcolor: "action.hover", p: 1, mb: 1.5, whiteSpace: "pre-wrap" }}>
        {"pveum user add provenance@pve\n"}
        {"pveum acl modify / --users provenance@pve --roles PVEAuditor\n"}
        {"pveum user token add provenance@pve audit --privsep 0\n"}
        {"cat /etc/pve/pve-root-ca.pem   # paste below: the node's certificate is verified against it"}
      </Box>
      <Stack spacing={1.5}>
        <FormControlLabel control={<Switch checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />}
          label="Sync from Proxmox" />
        <TextField size="small" label="API URL" placeholder="https://hypervisor:8006" value={draft.apiUrl}
          onChange={(e) => setDraft({ ...draft, apiUrl: e.target.value })} />
        <TextField size="small" label="Token ID" placeholder="provenance@pve!audit" value={draft.tokenId}
          onChange={(e) => setDraft({ ...draft, tokenId: e.target.value })} />
        <TextField size="small" label="Token secret" type="password" autoComplete="new-password" value={draft.tokenSecret}
          placeholder={settings.secretSet ? "saved — leave blank to keep it" : ""}
          onChange={(e) => setDraft({ ...draft, tokenSecret: e.target.value })} />
        <TextField size="small" multiline minRows={3} label="Cluster CA certificate (PEM)" value={draft.caCert}
          placeholder={"-----BEGIN CERTIFICATE-----\n…"}
          onChange={(e) => setDraft({ ...draft, caCert: e.target.value })}
          helperText="The contents of /etc/pve/pve-root-ca.pem. The node's certificate is verified against it, host name included. Blank uses the system's CAs." />
        {save.isError && <Alert severity="error">{err(save.error)}</Alert>}
        <Box><Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>Save</Button></Box>
      </Stack>
    </Paper>
  );
}

// The hypervisor's view of the estate: every guest, how full its filesystems are
// (through the guest agent -- including VMs that can never be enrolled, like Home
// Assistant OS), when each was last backed up, and what storage no guest owns.
export function ProxmoxPage() {
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: ["proxmox"], queryFn: getProxmox,
    refetchInterval: (q) => (q.state.data?.running ? 3000 : 60_000),
  });
  const [editing, setEditing] = useState(false);
  const sync = useMutation({ mutationFn: syncProxmox, onSuccess: () => void qc.invalidateQueries({ queryKey: ["proxmox"] }) });
  useEffect(() => { if (data && !data.settings.enabled) setEditing(true); }, [data]);
  if (!data) return null;
  const { settings, snapshot } = data;
  const orphanBytes = snapshot.orphans.reduce((n, o) => n + o.size, 0);

  return (
    <Box>
      <Stack direction="row" alignItems="center" spacing={2} sx={{ mb: 2 }}>
        <Typography variant="h5" sx={{ flexGrow: 1 }}>Proxmox</Typography>
        {settings.enabled && (
          <Typography variant="body2" color="text.secondary">
            {snapshot.syncedAt ? `Synced ${formatDateTime(snapshot.syncedAt)}` : "Not synced yet"}
            {snapshot.version ? ` · PVE ${snapshot.version}` : ""}
            {snapshot.nodes?.length ? ` · ${snapshot.nodes.join(", ")}` : ""}
          </Typography>
        )}
        {settings.enabled && (
          <Button variant="outlined" disabled={data.running || sync.isPending} onClick={() => sync.mutate()}>
            {data.running ? "Syncing…" : "Sync now"}
          </Button>
        )}
        <Button onClick={() => setEditing(!editing)}>{editing ? "Hide connection" : "Connection"}</Button>
      </Stack>

      {editing && <SetupCard settings={settings} onSaved={() => { void qc.invalidateQueries({ queryKey: ["proxmox"] }); }} />}

      {snapshot.error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          Cannot sync{snapshot.errorSince ? ` since ${formatDateTime(snapshot.errorSince)}` : ""}: {snapshot.error}
          {snapshot.guests.length > 0 ? " — showing the last successful sync." : ""}
        </Alert>
      )}

      {snapshot.guests.length > 0 && (
        <Paper variant="outlined" sx={{ mb: 2, overflowX: "auto" }}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>VMID</TableCell>
                <TableCell>Name</TableCell>
                <TableCell>Status</TableCell>
                <TableCell>Provenance host</TableCell>
                <TableCell>Fullest filesystem</TableCell>
                <TableCell>Last backup</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {snapshot.guests.map((g) => (
                <TableRow key={g.vmid} hover>
                  <TableCell>{g.vmid}</TableCell>
                  <TableCell>
                    {g.name}
                    {g.type === "lxc" && <Chip size="small" variant="outlined" label="CT" sx={{ ml: 0.5 }} />}
                    {g.template && <Chip size="small" variant="outlined" label="template" sx={{ ml: 0.5 }} />}
                  </TableCell>
                  <TableCell>
                    <Chip size="small" label={g.status} color={g.status === "running" ? "success" : "default"} variant="outlined" />
                  </TableCell>
                  <TableCell>
                    {g.hostname ? (
                      <Tooltip title={`Matched by ${g.matchBy}`}><span>{g.hostname}</span></Tooltip>
                    ) : (
                      <Typography variant="caption" color="text.secondary">not enrolled</Typography>
                    )}
                  </TableCell>
                  <TableCell><DiskCell g={g} /></TableCell>
                  <TableCell><BackupCell g={g} known={!!(snapshot.backupHistory || snapshot.archivesVisible)} /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Paper>
      )}

      {settings.enabled && snapshot.syncedAt && !(snapshot.archivesVisible && snapshot.disksVisible) && (
        <Alert severity="info" sx={{ mb: 2 }}>
          Proxmox lists backup archives only to a token that may also create backups ({"Datastore.AllocateSpace"} and
          {" VM.Backup"}), and disk volumes only to one that may change disks ({"VM.Config.Disk"}). This token is
          read-only, so last backups come from the backup jobs' logs, and leftover disks and backups of deleted VMs
          {" "}are not listed. To see them, grant those privileges to the token on hypervisor — it would then no longer be
          read-only.
        </Alert>
      )}

      {snapshot.orphans.length > 0 && (
        <Paper variant="outlined" sx={{ p: 2 }}>
          <Typography variant="h6">Storage no guest owns ({fmtBytes(orphanBytes)})</Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
            Disks and backups left behind by deleted or reconfigured VMs. Listed for review — nothing here is
            deleted by Provenance.
          </Typography>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Kind</TableCell><TableCell>Volume</TableCell><TableCell align="right">Size</TableCell>
                <TableCell>Created</TableCell><TableCell>Why</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {snapshot.orphans.map((o) => (
                <TableRow key={o.volid}>
                  <TableCell><Chip size="small" variant="outlined" label={o.kind} /></TableCell>
                  <TableCell><code>{o.volid}</code></TableCell>
                  <TableCell align="right">{fmtBytes(o.size)}</TableCell>
                  <TableCell>{o.created ? formatDateTime(o.created) : "—"}</TableCell>
                  <TableCell><Typography variant="caption">{o.note}</Typography></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Paper>
      )}
    </Box>
  );
}
