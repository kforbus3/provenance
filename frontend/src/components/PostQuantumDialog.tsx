import { useRef, useState } from "react";
import {
  Alert, Box, Button, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  FormControlLabel, LinearProgress, List, ListItem, MenuItem, Stack, TextField, Typography,
} from "@mui/material";
import { useQueryClient } from "@tanstack/react-query";
import {
  applyHostPQC, getHostPQC, type ApplyOutcome, type PQCPolicy,
} from "../api/pqc";
import { apiErrorText } from "../api/runtimeSettings";

export interface PQCTarget {
  id: string;
  hostname: string;
}

interface Row {
  host: PQCTarget;
  state: "waiting" | "running" | "done" | "failed";
  outcome?: ApplyOutcome;
  error?: string;
}

const POLICY_HELP: Record<string, string> = {
  "": "The host follows Provenance's own mode (Settings → Infrastructure → Post-quantum cryptography), now and when it changes.",
  off: "Provenance's key-exchange directive is removed from the host's sshd and its WireGuard pre-shared key is taken away. The distribution's defaults apply (Debian 13 still offers ML-KEM by default).",
  prefer: "The host's sshd keeps ML-KEM offered (restored ahead of a hardening list that dropped it), and its overlay tunnel gets a post-quantum pre-shared key or hybrid TLS groups. Classical clients still connect.",
  require: "The host's sshd accepts ONLY post-quantum hybrid key exchange — any SSH client older than OpenSSH 9.0 (or PuTTY without ML-KEM) can no longer connect to it, Provenance's own sessions included if Provenance cannot do ML-KEM. Needs OpenSSH 9.9 or newer on the host.",
};

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// One dialog for one host or many. Each host is applied in turn -- the server runs
// an apply in the background and this polls it -- because every change goes
// through a commit-confirm on the host and a failure on one should be read before
// the next is started, not discovered in a batch afterwards.
export function PostQuantumDialog({
  open, onClose, hosts,
}: { open: boolean; onClose: () => void; hosts: PQCTarget[] }) {
  const qc = useQueryClient();
  const [policy, setPolicy] = useState<PQCPolicy>("prefer");
  const [confirmCP, setConfirmCP] = useState(false);
  const [rows, setRows] = useState<Row[]>([]);
  const [busy, setBusy] = useState(false);
  const stop = useRef(false);

  const update = (i: number, patch: Partial<Row>) =>
    setRows((prev) => prev.map((r, j) => (j === i ? { ...r, ...patch } : r)));

  const run = async () => {
    stop.current = false;
    setBusy(true);
    const initial: Row[] = hosts.map((h) => ({ host: h, state: "waiting" }));
    setRows(initial);
    for (let i = 0; i < hosts.length; i++) {
      if (stop.current) break;
      update(i, { state: "running" });
      try {
        await applyHostPQC(hosts[i].id, policy, confirmCP);
      } catch (e) {
        update(i, { state: "failed", error: apiErrorText(e, "could not start") });
        continue;
      }
      // An apply's failure paths include waiting out a change that undoes itself
      // (a few minutes), so poll for up to 15.
      const deadline = Date.now() + 15 * 60 * 1000;
      let outcome: ApplyOutcome | undefined;
      while (Date.now() < deadline) {
        await sleep(2000);
        try {
          const s = await getHostPQC(hosts[i].id);
          outcome = s.outcome;
          if (outcome && !outcome.running) break;
        } catch {
          // keep polling: the backend may be briefly unreachable
        }
      }
      if (!outcome || outcome.running) {
        update(i, { state: "failed", error: "no result after 15 minutes; see the host's Post-quantum panel" });
      } else {
        update(i, { state: outcome.error ? "failed" : "done", outcome, error: outcome.error });
      }
    }
    setBusy(false);
    void qc.invalidateQueries({ queryKey: ["pqc-readiness"] });
    void qc.invalidateQueries({ queryKey: ["host-pqc"] });
  };

  const close = () => {
    if (busy) {
      stop.current = true;
      return;
    }
    setRows([]);
    onClose();
  };

  const started = rows.length > 0;
  return (
    <Dialog open={open} onClose={close} maxWidth="md" fullWidth>
      <DialogTitle>Post-quantum policy for {hosts.length === 1 ? hosts[0].hostname : `${hosts.length} hosts`}</DialogTitle>
      <DialogContent>
        {!started && (
          <>
            <Typography variant="body2" sx={{ mb: 2 }}>
              Sets each host's sshd key exchange and its overlay tunnel key. Every change is staged
              on the host together with its own undo, and is kept only after Provenance proves —
              from a new connection — that the host is still reachable the way the change intended.
              A host that cannot be reached afterwards undoes the change by itself within three
              minutes.
            </Typography>
            <TextField select fullWidth label="Policy" value={policy}
              onChange={(e) => setPolicy(e.target.value as PQCPolicy)} sx={{ mb: 1.5 }}>
              <MenuItem value="">Follow Provenance's mode</MenuItem>
              <MenuItem value="off">Off</MenuItem>
              <MenuItem value="prefer">Prefer post-quantum</MenuItem>
              <MenuItem value="require">Require post-quantum</MenuItem>
            </TextField>
            <Alert severity={policy === "require" ? "warning" : "info"} sx={{ mb: 1.5 }}>
              {POLICY_HELP[policy]}
            </Alert>
            <FormControlLabel
              control={<Checkbox checked={confirmCP} onChange={(e) => setConfirmCP(e.target.checked)} />}
              label="Include hosts that are part of Provenance's own control plane (I have a way back in that does not depend on Provenance)"
            />
          </>
        )}
        {started && (
          <List dense>
            {rows.map((r) => (
              <ListItem key={r.host.id} sx={{ display: "block" }}>
                <Stack direction="row" spacing={1} alignItems="center">
                  <Typography variant="subtitle2">{r.host.hostname}</Typography>
                  {r.state === "waiting" && <Chip size="small" label="waiting" />}
                  {r.state === "running" && <Chip size="small" color="info" label="applying…" />}
                  {r.state === "done" && <Chip size="small" color="success" label={`applied: ${r.outcome?.result?.effective ?? ""}`} />}
                  {r.state === "failed" && <Chip size="small" color="error" label="not applied — host left as it was" />}
                </Stack>
                {r.state === "running" && <LinearProgress sx={{ my: 0.5 }} />}
                {r.error && <Typography variant="body2" color="error" sx={{ mt: 0.5 }}>{r.error}</Typography>}
                {r.outcome?.result?.warnings?.map((w) => (
                  <Typography key={w} variant="body2" color="warning.main">⚠ {w}</Typography>
                ))}
                {r.outcome?.result?.steps && r.outcome.result.steps.length > 0 && (
                  <Box component="ul" sx={{ m: 0, pl: 3 }}>
                    {r.outcome.result.steps.map((s, k) => (
                      <li key={k}><Typography variant="caption">{s}</Typography></li>
                    ))}
                  </Box>
                )}
              </ListItem>
            ))}
          </List>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={close}>{busy ? "Stop after this host" : started ? "Close" : "Cancel"}</Button>
        {!started && (
          <Button variant="contained" color={policy === "require" ? "warning" : "primary"} onClick={() => void run()}>
            Apply
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}
