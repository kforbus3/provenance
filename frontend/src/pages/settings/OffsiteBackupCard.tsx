import { useEffect, useState } from "react";
import {
  Alert, Autocomplete, Button, FormControlLabel, Paper, Stack, Switch, TextField, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  copyOffsiteNow, getBackupPolicy, getOffsiteStatus, saveBackupPolicy, type OffsitePolicy,
} from "../../api/backups";
import { listHosts } from "../../api/hosts";
import { formatDateTime } from "../../lib/datetime";

// Backups written beside the database share its disk: whatever loses one loses
// both. This copies each new backup to another enrolled host over Provenance's
// own SSH, verifies it, and keeps a retention there.
export function OffsiteBackupCard() {
  const qc = useQueryClient();
  const { data: policy } = useQuery({ queryKey: ["backup-policy"], queryFn: getBackupPolicy });
  const { data: hostList } = useQuery({ queryKey: ["hosts"], queryFn: () => listHosts() });
  const [watching, setWatching] = useState(false);
  const { data: status } = useQuery({
    queryKey: ["backup-offsite"], queryFn: getOffsiteStatus,
    refetchInterval: watching ? 3000 : false,
  });
  const [draft, setDraft] = useState<OffsitePolicy | null>(null);
  const [saved, setSaved] = useState(false);
  useEffect(() => {
    if (policy && !draft) setDraft(policy.offsite ?? { enabled: false, hostId: "", path: "", keep: 0 });
  }, [policy, draft]);
  useEffect(() => {
    if (!watching) return;
    const t = setTimeout(() => setWatching(false), 120_000);
    return () => clearTimeout(t);
  }, [watching]);

  const save = useMutation({
    mutationFn: () => saveBackupPolicy({ ...policy!, offsite: { ...draft!, keep: Math.max(0, draft!.keep || 0) } }),
    onSuccess: () => { setSaved(true); void qc.invalidateQueries({ queryKey: ["backup-policy"] }); },
  });
  const copy = useMutation({ mutationFn: copyOffsiteNow, onSuccess: () => setWatching(true) });

  if (!policy || !draft) return null;
  const linux = (hostList?.hosts ?? []).filter((h) => h.protocol !== "rdp");
  const selected = linux.find((h) => h.id === draft.hostId) ?? null;
  const set = (p: Partial<OffsitePolicy>) => { setDraft({ ...draft, ...p }); setSaved(false); };
  const errAge = status?.errorSince ? formatDateTime(status.errorSince) : "";

  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 3 }}>
      <Typography variant="h6">Off-box copies</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, mb: 1.5 }}>
        Copy every new backup to another enrolled host (a NAS, typically) over Provenance's own SSH. Each copy
        is checked by SHA-256 on the target and the target keeps its own retention. The files are the encrypted
        backups with their HMAC tags — unreadable without the backup passphrase. Failures notify as{" "}
        <code>backup.offsite_failed</code>.
      </Typography>
      <FormControlLabel
        control={<Switch checked={draft.enabled} onChange={(e) => set({ enabled: e.target.checked })} />}
        label="Copy backups to another host"
      />
      <Stack direction={{ xs: "column", md: "row" }} spacing={2} sx={{ mt: 1, mb: 1.5 }}>
        <Autocomplete
          size="small" sx={{ minWidth: 220 }} options={linux} value={selected}
          getOptionLabel={(h) => h.hostname} isOptionEqualToValue={(a, b) => a.id === b.id}
          onChange={(_, h) => set({ hostId: h?.id ?? "" })}
          renderInput={(p) => <TextField {...p} label="Host" />}
          disabled={!draft.enabled}
        />
        <TextField size="small" label="Directory on that host" placeholder="/mnt/p03/backups/provenance"
          value={draft.path} onChange={(e) => set({ path: e.target.value })} sx={{ minWidth: 320 }}
          disabled={!draft.enabled} helperText="Absolute; created if missing (mode 0700). Old backups in it are pruned." />
        <TextField size="small" label="Keep there" type="number" value={draft.keep || ""}
          placeholder={String(policy.retentionCount)} onChange={(e) => set({ keep: Number(e.target.value) })}
          sx={{ width: 130 }} disabled={!draft.enabled} helperText="Blank = same as local" />
      </Stack>
      <Stack direction="row" spacing={1.5} sx={{ mb: 1 }}>
        <Button variant="contained" disabled={save.isPending} onClick={() => save.mutate()}>
          {saved ? "Saved" : "Save"}
        </Button>
        <Button variant="outlined" disabled={!policy.offsite?.enabled || copy.isPending || watching}
          onClick={() => copy.mutate()}>
          {watching ? "Copying…" : "Copy latest now"}
        </Button>
      </Stack>
      {save.isError && (
        <Alert severity="error" sx={{ mb: 1 }}>
          {(save.error as { response?: { data?: { error?: string } } })?.response?.data?.error ?? "Could not save."}
        </Alert>
      )}
      {status?.lastError ? (
        <Alert severity="warning">
          The last copy failed{errAge ? ` (failing since ${errAge})` : ""}: {status.lastError}
        </Alert>
      ) : status?.lastSuccessAt ? (
        <Typography variant="body2" color="text.secondary">
          Last copy: <code>{status.lastCopied}</code> to {status.host}:{status.path} at{" "}
          {formatDateTime(status.lastSuccessAt)} · SHA-256 verified · {status.copies} kept there
        </Typography>
      ) : policy.offsite?.enabled ? (
        <Typography variant="body2" color="text.secondary">No copy yet — the next backup is copied when it is made.</Typography>
      ) : null}
    </Paper>
  );
}
