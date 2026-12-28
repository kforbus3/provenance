import { useMemo, useState } from "react";
import {
  Alert, Box, Button, Checkbox, Chip, Dialog, DialogActions, DialogContent, DialogTitle, MenuItem, Paper,
  Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, ToggleButton,
  ToggleButtonGroup, Tooltip, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { formatDateTime } from "../lib/datetime";
import {
  detectionSummary, listDetections, matchesDetection, setDetectionState, sourceLabel,
  type Detection, type DetectionReporter, type DetectionSeverity, type DetectionState,
} from "../api/detections";

const STATES: { value: DetectionState; label: string }[] = [
  { value: "open", label: "Open" }, { value: "acknowledged", label: "Acknowledged" },
  { value: "resolved", label: "Resolved" }, { value: "ignored", label: "Ignored" },
];

const ACTIONS: Record<DetectionState, { label: string; help: string }> = {
  acknowledged: { label: "Acknowledge", help: "Somebody is looking at it. It leaves the open list." },
  resolved: { label: "Resolve", help: "Dealt with. It opens again if it is still there at the next report, or happens again." },
  ignored: { label: "Ignore", help: "Known and harmless. It never opens again." },
  open: { label: "Reopen", help: "Back to the open list." },
};

const PAGE = 100;

function sevColor(s: DetectionSeverity): "error" | "warning" | "info" | "default" {
  return s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : s === "low" ? "info" : "default";
}

function SevChip({ s }: { s: DetectionSeverity }) {
  return <Chip size="small" color={sevColor(s)} variant={s === "high" ? "outlined" : "filled"} label={s} />;
}

// DetectionsPage: what security tools on the hosts found, and what was decided
// about it. Gated by Host.Scan.
export function DetectionsPage() {
  const qc = useQueryClient();
  const [state, setState] = useState<DetectionState>("open");
  const [source, setSource] = useState("");
  const [host, setHost] = useState("");
  const [text, setText] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [shown, setShown] = useState(PAGE);
  const [detail, setDetail] = useState<Detection | null>(null);
  const [act, setAct] = useState<{ ids: string[]; to: DetectionState } | null>(null);

  const { data: list, isError } = useQuery({
    queryKey: ["detections", "list", state], queryFn: () => listDetections(state), refetchInterval: 30_000,
  });
  const { data: summary } = useQuery({
    queryKey: ["detections", "summary"], queryFn: detectionSummary, refetchInterval: 30_000,
  });

  const all = useMemo(() => list ?? [], [list]);
  const sources = useMemo(() => [...new Set(all.map((d) => d.source))].sort(), [all]);
  const hosts = useMemo(() => [...new Set(all.map((d) => d.hostname))].sort(), [all]);
  const rows = useMemo(
    () => all.filter((d) => (!source || d.source === source) && (!host || d.hostname === host) && matchesDetection(d, text)),
    [all, source, host, text],
  );
  // Only what is still in view can be acted on: a selection hidden by a filter
  // must not be resolved by surprise.
  const chosen = rows.filter((d) => picked.includes(d.id)).map((d) => d.id);
  const reset = () => { setPicked([]); setShown(PAGE); };
  const next = STATES.map((s) => s.value).filter((s) => s !== state);

  return (
    <Box sx={{ maxWidth: 1280 }}>
      <Typography variant="h5">Detections</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        What security tools running on your hosts found: files that match known malware or were changed after
        their package installed them, and anything that touched a honeypot.
      </Typography>

      {isError && <Alert severity="error" sx={{ mb: 2 }}>Detections could not be loaded.</Alert>}
      <Reporters reporters={summary?.reporters} />

      <Stack direction="row" spacing={2} sx={{ mb: 2 }} flexWrap="wrap" useFlexGap alignItems="center">
        <ToggleButtonGroup
          size="small" exclusive value={state} aria-label="State"
          onChange={(_, v: DetectionState | null) => { if (v) { setState(v); setSource(""); setHost(""); reset(); } }}
        >
          {STATES.map((s) => (
            <ToggleButton key={s.value} value={s.value}>{s.label} ({summary?.counts?.[s.value] ?? 0})</ToggleButton>
          ))}
        </ToggleButtonGroup>
        <TextField select size="small" label="Found by" value={source} sx={{ minWidth: 140 }}
          onChange={(e) => { setSource(e.target.value); reset(); }}>
          <MenuItem value="">Everything</MenuItem>
          {sources.map((s) => <MenuItem key={s} value={s}>{sourceLabel(s)}</MenuItem>)}
        </TextField>
        <TextField select size="small" label="Host" value={host} sx={{ minWidth: 140 }}
          onChange={(e) => { setHost(e.target.value); reset(); }}>
          <MenuItem value="">All hosts</MenuItem>
          {hosts.map((h) => <MenuItem key={h} value={h}>{h}</MenuItem>)}
        </TextField>
        <TextField size="small" label="Search" value={text} onChange={(e) => { setText(e.target.value); reset(); }} />
        <Box sx={{ flexGrow: 1 }} />
        {next.map((s) => (
          <Tooltip key={s} title={ACTIONS[s].help}>
            <span>
              <Button size="small" variant="outlined" disabled={chosen.length === 0} onClick={() => setAct({ ids: chosen, to: s })}>
                {ACTIONS[s].label}{chosen.length > 0 ? ` (${chosen.length})` : ""}
              </Button>
            </span>
          </Tooltip>
        ))}
      </Stack>

      <TableContainer component={Paper} variant="outlined">
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell padding="checkbox">
                <Checkbox
                  inputProps={{ "aria-label": "Select all" }}
                  checked={rows.length > 0 && chosen.length === rows.length}
                  indeterminate={chosen.length > 0 && chosen.length < rows.length}
                  onChange={(e) => setPicked(e.target.checked ? rows.map((d) => d.id) : [])}
                />
              </TableCell>
              <TableCell>Severity</TableCell><TableCell>Host</TableCell><TableCell>What</TableCell>
              <TableCell>File or address</TableCell><TableCell align="right">Times</TableCell><TableCell>Last seen</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {rows.slice(0, shown).map((d) => (
              <TableRow key={d.id} hover sx={{ cursor: "pointer" }} onClick={() => setDetail(d)}>
                <TableCell padding="checkbox" onClick={(e) => e.stopPropagation()}>
                  <Checkbox
                    inputProps={{ "aria-label": `Select ${d.title}` }} checked={picked.includes(d.id)}
                    onChange={(e) => setPicked((p) => (e.target.checked ? [...p, d.id] : p.filter((x) => x !== d.id)))}
                  />
                </TableCell>
                <TableCell><SevChip s={d.severity} /></TableCell>
                <TableCell>{d.hostname}</TableCell>
                <TableCell>
                  {d.title}
                  <Typography variant="caption" color="text.secondary" display="block">{sourceLabel(d.source)}</Typography>
                </TableCell>
                <TableCell sx={{ wordBreak: "break-all", fontFamily: "monospace" }}>{d.subject}</TableCell>
                <TableCell align="right">{d.occurrences}</TableCell>
                <TableCell sx={{ whiteSpace: "nowrap" }}>{formatDateTime(d.lastSeen)}</TableCell>
              </TableRow>
            ))}
            {rows.length === 0 && (
              <TableRow><TableCell colSpan={7}>
                <Typography variant="body2" color="text.secondary" sx={{ py: 2 }}>
                  {!list ? "Loading…" : all.length > 0 ? "Nothing matches the filters."
                    : (summary?.reporters?.length ?? 0) === 0 ? "No security tool has reported yet, so nothing has been checked."
                      : `Nothing ${state}.`}
                </Typography>
              </TableCell></TableRow>
            )}
          </TableBody>
        </Table>
      </TableContainer>
      {rows.length > shown && (
        <Button sx={{ mt: 1 }} onClick={() => setShown((n) => n + PAGE)}>Show more ({rows.length - shown} left)</Button>
      )}

      {detail && (
        <DetailDialog d={detail} onClose={() => setDetail(null)} actions={next}
          onAct={(to) => { setAct({ ids: [detail.id], to }); setDetail(null); }} />
      )}
      {act && (
        <ActDialog {...act} onClose={() => setAct(null)}
          onDone={() => { setAct(null); reset(); void qc.invalidateQueries({ queryKey: ["detections"] }); }} />
      )}
    </Box>
  );
}

// Reporters answers "is anything actually being checked?" An empty list means
// nothing unless the tools behind it are running.
function Reporters({ reporters }: { reporters?: DetectionReporter[] }) {
  const [open, setOpen] = useState(false);
  if (!reporters) return null;
  if (reporters.length === 0) {
    return (
      <Alert severity="info" sx={{ mb: 2 }}>
        No host is running a file scanner or honeypot yet. Install one with a playbook; see Detections in Help.
      </Alert>
    );
  }
  const bad = reporters.filter((r) => r.stale || r.error);
  const by = [...new Set(reporters.map((r) => r.source))].map(
    (s) => `${sourceLabel(s)} on ${reporters.filter((r) => r.source === s).length} host(s)`);
  return (
    <>
      <Alert severity={bad.length ? "warning" : "success"} sx={{ mb: 2 }}
        action={<Button color="inherit" size="small" onClick={() => setOpen(true)}>Details</Button>}>
        {by.join(", ")}.{" "}
        {bad.length > 0
          ? `Not reporting properly: ${bad.map((r) => `${r.hostname} (${sourceLabel(r.source)})`).join(", ")}.`
          : "All reporting."}
      </Alert>
      {open && (
        <Dialog open onClose={() => setOpen(false)} maxWidth="md" fullWidth>
          <DialogTitle>What is being checked</DialogTitle>
          <DialogContent>
            <Table size="small">
              <TableHead><TableRow>
                <TableCell>Host</TableCell><TableCell>Tool</TableCell><TableCell>Last report</TableCell><TableCell>Details</TableCell>
              </TableRow></TableHead>
              <TableBody>
                {reporters.map((r) => (
                  <TableRow key={r.hostId + r.source}>
                    <TableCell>{r.hostname}</TableCell>
                    <TableCell>{sourceLabel(r.source)}</TableCell>
                    <TableCell>
                      {formatDateTime(r.generatedAt)}{" "}
                      {r.stale && <Chip size="small" color="warning" label="Overdue" />}
                    </TableCell>
                    <TableCell>
                      {r.error && <Typography variant="body2" color="error">{r.error}</Typography>}
                      <Typography variant="body2" color="text.secondary">
                        {Object.entries(r.stats ?? {}).map(([k, v]) => `${k}: ${v}`).join(" · ")}
                      </Typography>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </DialogContent>
          <DialogActions><Button onClick={() => setOpen(false)}>Close</Button></DialogActions>
        </Dialog>
      )}
    </>
  );
}

function DetailDialog({ d, actions, onAct, onClose }: {
  d: Detection; actions: DetectionState[]; onAct: (to: DetectionState) => void; onClose: () => void;
}) {
  const facts: [string, string][] = [
    ["Host", d.hostname], ["Found by", sourceLabel(d.source)], ["File or address", d.subject],
    ["First seen", formatDateTime(d.firstSeen)], ["Last seen", formatDateTime(d.lastSeen)], ["Times", String(d.occurrences)],
    ...Object.entries(d.attrs ?? {}),
  ];
  if (d.clearedAt) facts.push(["No longer reported since", formatDateTime(d.clearedAt)]);
  if (d.stateBy || d.note) facts.push(["Decision", `${d.state}${d.stateBy ? ` by ${d.stateBy}` : ""}, ${formatDateTime(d.stateAt)}`]);
  if (d.note) facts.push(["Note", d.note]);
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle><Stack direction="row" spacing={1} alignItems="center"><SevChip s={d.severity} /><span>{d.title}</span></Stack></DialogTitle>
      <DialogContent>
        {d.detail && <Typography sx={{ mb: 2, whiteSpace: "pre-wrap" }}>{d.detail}</Typography>}
        <Table size="small"><TableBody>
          {facts.map(([k, v]) => (
            <TableRow key={k}>
              <TableCell sx={{ width: 200, color: "text.secondary" }}>{k}</TableCell>
              <TableCell sx={{ wordBreak: "break-all", whiteSpace: "pre-wrap" }}>{v}</TableCell>
            </TableRow>
          ))}
        </TableBody></Table>
      </DialogContent>
      <DialogActions>
        {actions.map((s) => <Button key={s} onClick={() => onAct(s)}>{ACTIONS[s].label}</Button>)}
        <Button onClick={onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  );
}

function ActDialog({ ids, to, onClose, onDone }: { ids: string[]; to: DetectionState; onClose: () => void; onDone: () => void }) {
  const [note, setNote] = useState("");
  const m = useMutation({ mutationFn: () => setDetectionState(ids, to, note), onSuccess: onDone });
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{ACTIONS[to].label} {ids.length === 1 ? "this detection" : `${ids.length} detections`}</DialogTitle>
      <DialogContent>
        <Typography sx={{ mb: 2 }}>{ACTIONS[to].help}</Typography>
        <TextField fullWidth multiline minRows={2} label="Note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
        {m.isError && <Alert severity="error" sx={{ mt: 2 }}>That did not save. Nothing was changed.</Alert>}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="contained" disabled={m.isPending} onClick={() => m.mutate()}>{ACTIONS[to].label}</Button>
      </DialogActions>
    </Dialog>
  );
}
