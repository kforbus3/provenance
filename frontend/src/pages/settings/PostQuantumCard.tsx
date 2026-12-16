import { useState } from "react";
import {
  Alert, Box, Button, Chip, Collapse, Dialog, DialogActions, DialogContent, DialogTitle, MenuItem,
  Paper, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, Tooltip,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  getPQCReadiness, isPostQuantumKex, reconcileJumpPQC, PQC_MODE_LABEL,
  type HostReadiness, type PQCMode,
} from "../../api/pqc";
import { apiErrorText, saveRuntimeSettings } from "../../api/runtimeSettings";
import { PostQuantumDialog, type PQCTarget } from "../../components/PostQuantumDialog";

const MODE_HELP: Record<PQCMode, string> = {
  off: "Library defaults, exactly as before this setting existed. Provenance's SSH client still offers ML-KEM first (Go's default), so modern hosts are often post-quantum already; FIPS mode and the OpenVPN overlay stay classical.",
  prefer: "Hybrid ML-KEM key exchange first everywhere Provenance connects — SSH to hosts and the jump host, the OpenVPN overlay, FIPS mode included — with classical fallback, so nothing becomes unreachable. New WireGuard enrollments get a pre-shared key.",
  require: "Provenance refuses any classical key exchange: hosts and a jump host without ML-KEM (OpenSSH older than 9.9) become unreachable, and the jump host's sshd accepts only post-quantum clients. Check the list below first.",
};

function KexChip({ kex }: { kex?: string }) {
  if (!kex) return <Chip size="small" variant="outlined" label="not seen yet" />;
  const pq = isPostQuantumKex(kex);
  return (
    <Tooltip title={pq ? "post-quantum hybrid" : "classical"}>
      <Chip size="small" color={pq ? "success" : "warning"} variant={pq ? "filled" : "outlined"} label={kex} />
    </Tooltip>
  );
}

function capableLabel(h: HostReadiness): string {
  const v = h.opensshVersion || h.sshVersion || "";
  const short = v.split(/[ ,]/)[0] || "OpenSSH ?";
  if (h.capable === "yes") return `${short} — ML-KEM`;
  if (h.capable === "no") return `${short} — no ML-KEM`;
  return `${short} — unknown`;
}

function overlayLabel(h: HostReadiness): string {
  if (!h.wgAddress) return "direct";
  if (h.overlay === "openvpn") return h.overlayState === "hybrid-groups" ? "OpenVPN, hybrid groups" : "OpenVPN, classical groups";
  return h.hasWgPsk ? "WireGuard + pre-shared key" : "WireGuard, no pre-shared key";
}

// Post-quantum cryptography: Provenance's own mode, what the jump host and every
// host actually negotiated, and what switching to require would cost -- before it
// is switched, not after.
export function PostQuantumCard() {
  const qc = useQueryClient();
  const { data, isError, error } = useQuery({
    queryKey: ["pqc-readiness"], queryFn: getPQCReadiness, refetchInterval: 30000, retry: false,
  });
  const [mode, setMode] = useState<PQCMode | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [applyTo, setApplyTo] = useState<PQCTarget[] | null>(null);
  const [showAll, setShowAll] = useState(false);

  const save = useMutation({
    mutationFn: (m: PQCMode) => saveRuntimeSettings({ "security.pqc_mode": m }),
    onSuccess: (_d, m) => {
      setMsg(`Provenance's mode is now ${PQC_MODE_LABEL[m]}. New connections use it at once; the jump host is being brought to it.`);
      setMode(null);
      void qc.invalidateQueries({ queryKey: ["runtime-settings"] });
      setTimeout(() => void qc.invalidateQueries({ queryKey: ["pqc-readiness"] }), 3000);
    },
    onError: (e) => setMsg(apiErrorText(e, "Saving the mode failed")),
  });
  const reconcile = useMutation({
    mutationFn: reconcileJumpPQC,
    onSuccess: (st) => {
      setMsg(st.error ? `Jump host: ${st.error}` : `Jump host checked: ${st.description}${st.changed ? " (changed)" : ""}`);
      void qc.invalidateQueries({ queryKey: ["pqc-readiness"] });
    },
    onError: (e) => setMsg(apiErrorText(e, "Checking the jump host failed")),
  });

  if (isError) {
    return (
      <Paper variant="outlined" sx={{ p: 2, mb: 2 }}>
        <Typography variant="h6">Post-quantum cryptography</Typography>
        <Alert severity="warning">{apiErrorText(error, "The post-quantum report is not available.")}</Alert>
      </Paper>
    );
  }
  if (!data) return null;

  const chosen = mode ?? data.mode;
  const blockers = data.hosts.filter((h) => h.requireBlocks);
  const onSave = () => {
    if (chosen === "require" && data.mode !== "require" && (blockers.length > 0 || !data.jump.capable)) {
      setConfirm(true);
      return;
    }
    save.mutate(chosen);
  };
  const shown = showAll ? data.hosts : data.hosts.slice(0, 12);
  const eligible = data.hosts.filter((h) => h.eligible).map((h) => ({ id: h.hostId, hostname: h.hostname }));

  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 2 }}>
      <Stack direction="row" alignItems="center" spacing={1.5} sx={{ mb: 1 }}>
        <Typography variant="h6">Post-quantum cryptography</Typography>
        <Chip size="small" label={`Mode: ${PQC_MODE_LABEL[data.mode]}`}
          color={data.mode === "off" ? "default" : "primary"} />
        <Chip size="small" variant="outlined"
          label={`${data.counts.postQuantum} of ${data.counts.hosts} hosts post-quantum`}
          color={data.counts.postQuantum === data.counts.hosts && data.counts.hosts > 0 ? "success" : "default"} />
      </Stack>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Hybrid ML-KEM key exchange (FIPS 203 combined with X25519 or a NIST curve) protects
        recorded traffic against later decryption by a quantum computer. Provenance's own mode
        governs its connections and the jump host; each host's sshd and overlay key are set per
        host below or from Hosts → Bulk actions.
      </Typography>

      <Stack direction={{ xs: "column", sm: "row" }} spacing={2} alignItems="flex-start" sx={{ mb: 1 }}>
        <TextField select size="small" label="Provenance's mode" value={chosen} sx={{ minWidth: 200 }}
          onChange={(e) => setMode(e.target.value as PQCMode)}>
          <MenuItem value="off">Off</MenuItem>
          <MenuItem value="prefer">Prefer</MenuItem>
          <MenuItem value="require">Require</MenuItem>
        </TextField>
        <Button variant="contained" disabled={chosen === data.mode || save.isPending} onClick={onSave}>
          Save mode
        </Button>
      </Stack>
      <Alert severity={chosen === "require" ? "warning" : "info"} sx={{ mb: 2 }}>{MODE_HELP[chosen]}</Alert>
      {msg && <Alert severity="success" onClose={() => setMsg(null)} sx={{ mb: 2 }}>{msg}</Alert>}

      <Typography variant="subtitle2">Jump host</Typography>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap sx={{ mb: 2 }}>
        <Typography variant="body2">{data.jump.description || "not checked yet"}</Typography>
        <KexChip kex={data.jumpKex?.kex} />
        <Button size="small" onClick={() => reconcile.mutate()} disabled={reconcile.isPending}>
          Check and apply now
        </Button>
      </Stack>
      {data.jump.error && <Alert severity="error" sx={{ mb: 2 }}>{data.jump.error}</Alert>}

      <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1 }}>
        <Typography variant="subtitle2" sx={{ flexGrow: 1 }}>
          Hosts — {data.counts.classical} classical, {data.counts.unknown} not seen yet
          {data.counts.wgHosts > 0 && `, ${data.counts.wgWithPsk} of ${data.counts.wgHosts} WireGuard tunnels with a pre-shared key`}
        </Typography>
        {eligible.length > 0 && (
          <Button size="small" variant="outlined" onClick={() => setApplyTo(eligible)}>
            Apply policy to all eligible hosts…
          </Button>
        )}
      </Stack>
      {data.counts.requireBlocks > 0 && (
        <Alert severity="info" sx={{ mb: 1 }}>
          {data.counts.requireBlocks} host(s) could not be reached under Require. They can stay on
          Prefer; or upgrade them to OpenSSH 9.9 or newer (Debian 13 ships 10.0).
        </Alert>
      )}
      <TableContainer>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Host</TableCell>
              <TableCell>OpenSSH</TableCell>
              <TableCell>Last session</TableCell>
              <TableCell>Policy</TableCell>
              <TableCell>Overlay</TableCell>
              <TableCell>Notes</TableCell>
              <TableCell />
            </TableRow>
          </TableHead>
          <TableBody>
            {shown.map((h) => (
              <TableRow key={h.hostId}>
                <TableCell>{h.hostname}</TableCell>
                <TableCell>{capableLabel(h)}</TableCell>
                <TableCell><KexChip kex={h.sshKex} /></TableCell>
                <TableCell>
                  {h.policy === "" ? `Follow (${PQC_MODE_LABEL[h.effective]})` : PQC_MODE_LABEL[h.policy as PQCMode]}
                  {h.appliedPolicy && <Typography variant="caption" display="block" color="text.secondary">applied: {h.appliedPolicy}</Typography>}
                  {h.applyError && <Typography variant="caption" display="block" color="error">last apply failed</Typography>}
                </TableCell>
                <TableCell>{overlayLabel(h)}</TableCell>
                <TableCell>
                  {!h.eligible && h.reason && <Typography variant="caption" display="block" color="text.secondary">{h.reason}</Typography>}
                  {h.notes.map((n) => <Typography key={n} variant="caption" display="block">{n}</Typography>)}
                </TableCell>
                <TableCell>
                  {h.eligible && (
                    <Button size="small" onClick={() => setApplyTo([{ id: h.hostId, hostname: h.hostname }])}>Apply…</Button>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
      {data.hosts.length > 12 && (
        <Button size="small" onClick={() => setShowAll((v) => !v)}>
          {showAll ? "Show fewer" : `Show all ${data.hosts.length}`}
        </Button>
      )}

      <Box sx={{ mt: 2 }}>
        <Typography variant="subtitle2">What this covers</Typography>
        <Box component="ul" sx={{ mt: 0.5 }}>
          {data.covered.map((c) => <li key={c}><Typography variant="body2">{c}</Typography></li>)}
        </Box>
        <Typography variant="subtitle2">What it does not</Typography>
        <Box component="ul" sx={{ mt: 0.5, mb: 0 }}>
          {data.limits.map((c) => <li key={c}><Typography variant="body2" color="text.secondary">{c}</Typography></li>)}
        </Box>
      </Box>

      <Dialog open={confirm} onClose={() => setConfirm(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Require post-quantum key exchange?</DialogTitle>
        <DialogContent>
          {!data.jump.capable && (
            <Alert severity="error" sx={{ mb: 2 }}>
              The jump host cannot do ML-KEM ({data.jump.openssh || "version unknown"}). Every
              connection goes through it, so under Require Provenance would reach no host at all.
              Rebuild the jump host from the current image first.
            </Alert>
          )}
          {blockers.length > 0 && (
            <>
              <Typography variant="body2" sx={{ mb: 1 }}>
                Provenance would stop being able to connect to these {blockers.length} host(s):
              </Typography>
              <Collapse in>
                <Box component="ul" sx={{ mt: 0 }}>
                  {blockers.map((h) => (
                    <li key={h.hostId}><Typography variant="body2">{h.hostname} — {capableLabel(h)}</Typography></li>
                  ))}
                </Box>
              </Collapse>
            </>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirm(false)}>Cancel</Button>
          <Button color="warning" variant="contained" onClick={() => { setConfirm(false); save.mutate("require"); }}>
            Require anyway
          </Button>
        </DialogActions>
      </Dialog>
      {applyTo && <PostQuantumDialog open hosts={applyTo} onClose={() => setApplyTo(null)} />}
    </Paper>
  );
}
