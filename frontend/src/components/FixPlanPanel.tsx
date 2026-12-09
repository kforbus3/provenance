import { useState } from "react";
import {
  Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle,
  Paper, Stack, Table, TableBody, TableCell, TableHead, TableRow, Tooltip, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { applyFixPlan, getFixPlan, type FixPlan } from "../api/vulnscan";
import { getCommandRun } from "../api/commands";
import { useAuthStore } from "../store/auth";
import { formatDateTime } from "../lib/datetime";

// The step after "N fixable CVEs": which pending updates fix how many of them, and
// a button that installs exactly those -- through the ad-hoc command runner, so the
// run and its output are recorded like any other command.
export function FixPlanPanel({ scanId }: { scanId: string }) {
  const qc = useQueryClient();
  const has = useAuthStore((s) => s.has);
  const canApply = has("Command.Run") && has("Host.Sudo");
  const { data: plan, isLoading, isError } = useQuery<FixPlan>({
    queryKey: ["fix-plan", scanId],
    queryFn: () => getFixPlan(scanId),
    retry: false,
  });
  const [confirming, setConfirming] = useState(false);
  const [runId, setRunId] = useState<string | null>(null);
  const [applyError, setApplyError] = useState<string | null>(null);

  const apply = useMutation({
    mutationFn: (p: FixPlan) => applyFixPlan(scanId, p.packages.map((x) => x.name)),
    onSuccess: (r) => { setRunId(r.runId); setConfirming(false); setApplyError(null); },
    onError: (e: unknown) => {
      const err = e as { response?: { status?: number; data?: { error?: string } } };
      setApplyError(err.response?.data?.error ?? "Could not start the update run.");
      setConfirming(false);
      // A 409 means the plan moved; show the current one.
      if (err.response?.status === 409) void qc.invalidateQueries({ queryKey: ["fix-plan", scanId] });
    },
  });
  const run = useQuery({
    queryKey: ["command-run", runId],
    queryFn: () => getCommandRun(runId as string),
    enabled: !!runId,
    refetchInterval: (q) => {
      const s = q.state.data?.status;
      return s === "completed" || s === "failed" ? false : 3000;
    },
  });

  if (isLoading) return <CircularProgress size={18} sx={{ mt: 1 }} />;
  if (isError || !plan) return null;
  if (plan.fixable === 0) return null;

  const pct = plan.fixable ? Math.round((plan.fixedByUpdates / plan.fixable) * 100) : 0;
  const done = run.data?.status === "completed" || run.data?.status === "failed";

  return (
    <Paper variant="outlined" sx={{ p: 1.5, mt: 1 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography variant="subtitle2">Fix plan</Typography>
        <Typography variant="body2">
          {plan.packages.length > 0
            ? `${plan.packages.length} pending update${plan.packages.length === 1 ? "" : "s"} fix ${plan.fixedByUpdates} of the ${plan.fixable} fixable CVEs (${pct}%).`
            : `None of the ${plan.fixable} fixable CVEs is fixed by an update this host is offered.`}
        </Typography>
        {plan.kernelCves > 0 && (
          <Tooltip title="Fixed by the kernel image update, which takes effect only after a reboot.">
            <Chip size="small" color="warning" variant="outlined" label={`${plan.kernelCves} need a reboot`} />
          </Tooltip>
        )}
        {plan.notOffered > 0 && (
          <Tooltip title="A fix exists upstream but no pending update reaches it: held, Debian no-DSA, not on this host's mirror yet, or a release upgrade away.">
            <Chip size="small" variant="outlined" label={`${plan.notOffered} not offered`} />
          </Tooltip>
        )}
        {plan.orphaned > 0 && (
          <Tooltip title="On packages no repository offers any more: remove them rather than update.">
            <Chip size="small" color="warning" label={`${plan.orphaned} orphaned`} />
          </Tooltip>
        )}
        <Box sx={{ flexGrow: 1 }} />
        {plan.command && canApply && !runId && (
          <Button size="small" variant="contained" onClick={() => setConfirming(true)}>
            Apply {plan.packages.length} update{plan.packages.length === 1 ? "" : "s"}
          </Button>
        )}
      </Stack>
      {plan.rebootPending && (
        <Alert severity="info" sx={{ mt: 1 }}>
          This host is already waiting for a reboot{plan.rebootReason ? `: ${plan.rebootReason}` : ""}.
        </Alert>
      )}
      {plan.note && plan.packages.length > 0 && (
        <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 0.5 }}>{plan.note}</Typography>
      )}
      {plan.packages.length > 0 && (
        <Table size="small" sx={{ mt: 1 }}>
          <TableHead>
            <TableRow>
              <TableCell>Package</TableCell>
              <TableCell>To version</TableCell>
              <TableCell align="right">CVEs fixed</TableCell>
              <TableCell align="right">Critical</TableCell>
              <TableCell align="right">High</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {plan.packages.map((p) => (
              <TableRow key={p.name}>
                <TableCell>
                  <Stack direction="row" spacing={0.5} alignItems="center">
                    <code>{p.name}</code>
                    {p.kernel && <Chip size="small" color="warning" variant="outlined" label="kernel · reboot" />}
                    {p.security && <Chip size="small" variant="outlined" label="security" />}
                    {p.companion && (
                      <Tooltip title={p.companion}><Chip size="small" variant="outlined" label="companion" /></Tooltip>
                    )}
                  </Stack>
                </TableCell>
                <TableCell><code>{p.toVersion}</code></TableCell>
                <TableCell align="right">{p.cves || "—"}</TableCell>
                <TableCell align="right">{p.critical || "—"}</TableCell>
                <TableCell align="right">{p.high || "—"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {plan.updatesCheckedAt && (
        <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 0.5 }}>
          Pending updates as read from the host's package cache {formatDateTime(plan.updatesCheckedAt)}.
        </Typography>
      )}
      {applyError && <Alert severity="error" sx={{ mt: 1 }}>{applyError}</Alert>}
      {runId && (
        <Box sx={{ mt: 1 }}>
          <Stack direction="row" spacing={1} alignItems="center">
            {!done && <CircularProgress size={14} />}
            <Typography variant="body2">
              Update run {run.data?.status ?? "starting"}
              {done ? " — the host's facts are refreshed on the next sweep and a new scan has been started." : "…"}
            </Typography>
          </Stack>
          {run.data?.output && (
            <Box component="pre" sx={{ maxHeight: 240, overflow: "auto", fontSize: 12, bgcolor: "action.hover", p: 1, mt: 0.5 }}>
              {run.data.output}
            </Box>
          )}
        </Box>
      )}

      <Dialog open={confirming} onClose={() => setConfirming(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Install {plan.packages.length} update{plan.packages.length === 1 ? "" : "s"} on {plan.hostname}?</DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ mb: 1 }}>
            Runs as root on {plan.hostname} with {plan.packageManager === "dnf" ? "dnf" : "apt-get"}, installing only these
            packages (held packages are skipped):
          </Typography>
          <Box component="pre" sx={{ fontSize: 12, bgcolor: "action.hover", p: 1, whiteSpace: "pre-wrap" }}>
            {plan.packages.map((p) => `${p.name} → ${p.toVersion}`).join("\n")}
          </Box>
          {plan.rebootAfter && (
            <Alert severity="warning" sx={{ mt: 1 }}>
              This includes a new kernel. It takes effect at the next reboot, which this does not do — reboot the
              host when it suits you; until then the kernel CVEs remain live.
            </Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirming(false)}>Cancel</Button>
          <Button variant="contained" disabled={apply.isPending} onClick={() => apply.mutate(plan)}>
            Install
          </Button>
        </DialogActions>
      </Dialog>
    </Paper>
  );
}
