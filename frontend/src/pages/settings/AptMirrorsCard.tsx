import { useEffect, useState } from "react";
import {
  Alert, Button, Chip, FormControlLabel, Paper, Stack, Switch, Table, TableBody, TableCell,
  TableHead, TableRow, TextField, Tooltip, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  checkAptMirrorsNow, getAptMirrors, mirrorKey, saveAptMirrorSettings,
  type AptMirrorCheck, type AptMirrorSettings,
} from "../../api/aptMirrors";
import { formatDateTime } from "../../lib/datetime";

const WARN_HOURS = 30;
const CRIT_HOURS = 72;

// The verdict for one suite, mirroring aptmirror.Status on the backend.
function verdict(c?: AptMirrorCheck): { color: "success" | "warning" | "error" | "default"; label: string } {
  if (!c) return { color: "default", label: "not checked yet" };
  const hours = (s?: string) => (s ? (Date.now() - new Date(s).getTime()) / 3_600_000 : 0);
  if (c.error && hours(c.errorSince) >= 12) return { color: "warning", label: "comparison failing" };
  if (c.outdated > 0 && hours(c.behindSince) >= CRIT_HOURS) return { color: "error", label: `${c.outdated} behind` };
  if (c.outdated > 0 && hours(c.behindSince) >= WARN_HOURS) return { color: "warning", label: `${c.outdated} behind` };
  if (c.outdated > 0) return { color: "default", label: `${c.outdated} newer upstream (syncing)` };
  if (c.error) return { color: "default", label: "last comparison failed" };
  return { color: "success", label: "current" };
}

// Every pending-update count is read from a mirror. This card shows whether those
// mirrors are keeping up with the official archive -- compared package by package,
// not by trusting the mirror's own sync log.
export function AptMirrorsCard() {
  const qc = useQueryClient();
  const { data, refetch } = useQuery({
    queryKey: ["apt-mirrors"],
    queryFn: getAptMirrors,
    refetchInterval: (q) => (q.state.data?.running ? 5000 : false),
  });
  const [draft, setDraft] = useState<AptMirrorSettings | null>(null);
  useEffect(() => { if (data && !draft) setDraft(data.settings); }, [data, draft]);
  const save = useMutation({
    mutationFn: saveAptMirrorSettings,
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["apt-mirrors"] }); },
  });
  const check = useMutation({
    mutationFn: checkAptMirrorsNow,
    onSuccess: () => { setTimeout(() => void refetch(), 1000); },
  });
  if (!data || !draft) return null;
  const checks = new Map(data.checks.map((c) => [mirrorKey(c.mirrorUri, c.suite), c]));
  const setOverride = (k: string, v: string | undefined) => {
    const u = { ...(draft.upstreams ?? {}) };
    if (v === undefined) delete u[k]; else u[k] = v;
    setDraft({ ...draft, upstreams: u });
  };

  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 2 }}>
      <Typography variant="h6">Package mirror freshness</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
        Every host's pending-update count comes from the mirror it installs from. A mirror that stops
        refreshing makes the fleet look patched. Every three hours Provenance compares each mirror suite the
        hosts read with the official archive, package by package, and alerts (<code>apt.mirror_stale</code>) once
        something has been behind for {WARN_HOURS} hours — longer than a nightly sync.
      </Typography>
      <Stack direction="row" spacing={2} alignItems="center" sx={{ mb: 1 }}>
        <FormControlLabel
          control={<Switch checked={!draft.disabled} onChange={(e) => setDraft({ ...draft, disabled: !e.target.checked })} />}
          label="Compare mirrors with the official archive"
        />
        <Button size="small" variant="outlined" disabled={data.running || check.isPending || draft.disabled}
          onClick={() => check.mutate()}>
          {data.running ? "Checking…" : "Check now"}
        </Button>
        <Button size="small" variant="contained" disabled={save.isPending} onClick={() => save.mutate(draft)}>
          Save
        </Button>
      </Stack>
      {save.isError && <Alert severity="error" sx={{ mb: 1 }}>Could not save: check the upstream URLs.</Alert>}
      {data.suites.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          No apt sources reported yet. Hosts report which repositories they read within a few minutes of a
          monitor sweep.
        </Typography>
      ) : (
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Mirror</TableCell>
              <TableCell>Suite</TableCell>
              <TableCell align="right">Hosts</TableCell>
              <TableCell>Compared with</TableCell>
              <TableCell>Status</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {data.suites.map((s) => {
              const k = mirrorKey(s.mirrorUri, s.suite);
              const c = checks.get(k);
              const v = verdict(c);
              const override = draft.upstreams?.[k];
              return (
                <TableRow key={k}>
                  <TableCell><code>{s.mirrorUri}</code></TableCell>
                  <TableCell>
                    <Tooltip title={`${s.components.join(", ")} · ${s.archs.join(", ")}`}><span>{s.suite}</span></Tooltip>
                  </TableCell>
                  <TableCell align="right">{s.hosts}</TableCell>
                  <TableCell sx={{ minWidth: 280 }}>
                    <TextField
                      size="small" fullWidth variant="standard"
                      placeholder={s.upstreamOverridden ? "" : s.upstream || "(not compared)"}
                      value={override ?? ""}
                      onChange={(e) => setOverride(k, e.target.value)}
                      helperText={override !== undefined
                        ? (override === "" ? "empty: this suite is skipped" : "override")
                        : (s.upstream ? "detected from the suite name" : s.skip)}
                    />
                    {override !== undefined && (
                      <Button size="small" onClick={() => setOverride(k, undefined)}>Use detected</Button>
                    )}
                  </TableCell>
                  <TableCell>
                    {s.skip && !c ? (
                      <Typography variant="caption" color="text.secondary">{s.skip}</Typography>
                    ) : (
                      <Stack spacing={0.5}>
                        <Chip size="small" color={v.color} label={v.label} sx={{ alignSelf: "flex-start" }} />
                        {c && c.outdated > 0 && (
                          <Typography variant="caption" color="text.secondary">
                            {c.behind.slice(0, 3).map((b) => `${b.package} ${b.mirror} < ${b.upstream}`).join(", ")}
                            {c.outdated > 3 ? ` and ${c.outdated - 3} more` : ""}
                            {c.behindSince ? ` · since ${formatDateTime(c.behindSince)}` : ""}
                          </Typography>
                        )}
                        {c?.error && <Typography variant="caption" color="error">{c.error}</Typography>}
                        {c && !c.error && c.outdated === 0 && (
                          <Typography variant="caption" color="text.secondary">
                            {c.compared.toLocaleString()} packages compared · {formatDateTime(c.checkedAt)}
                          </Typography>
                        )}
                      </Stack>
                    )}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}
    </Paper>
  );
}
