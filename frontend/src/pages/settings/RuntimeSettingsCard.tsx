import { useMemo, useState } from "react";
import {
  Alert, Box, Button, Chip, FormControlLabel, MenuItem, Paper, Stack, Switch, TextField,
  Tooltip, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  apiErrorText, copyRuntimeSettingsFromEnvironment, getRuntimeSettings, saveRuntimeSettings,
  type RuntimeSetting,
} from "../../api/runtimeSettings";

const RUNTIME_SETTINGS_KEY = ["runtime-settings"];

function useRuntimeSettings() {
  return useQuery({ queryKey: RUNTIME_SETTINGS_KEY, queryFn: getRuntimeSettings });
}

function SourceChip({ s }: { s: RuntimeSetting }) {
  if (s.source === "settings") return <Chip size="small" color="primary" label="Set here" />;
  if (s.source === "environment") {
    const title = s.kind === "secret" ? `Set by ${s.env}` : `${s.env}=${s.envValue ?? ""}`;
    return (
      <Tooltip title={title}>
        <Chip size="small" variant="outlined" label={`From ${s.env}`} />
      </Tooltip>
    );
  }
  return <Chip size="small" variant="outlined" label="Default" />;
}

function hint(s: RuntimeSetting): string {
  const parts = [s.help];
  if (s.kind !== "secret" && s.kind !== "bool") {
    const d = s.default === "" ? "empty" : s.default;
    parts.push(`Default: ${d}${s.unit ? ` ${s.unit}` : ""}.`);
  }
  if (s.min && s.max && (s.kind === "duration" || s.kind === "int")) {
    parts.push(`Between ${s.min} and ${s.max}${s.zeroMeans ? `, or 0 for ${s.zeroMeans}` : ""}.`);
  }
  return parts.join(" ");
}

interface FieldProps {
  s: RuntimeSetting;
  draft: string | null | undefined; // undefined = unchanged, null = reset
  onChange: (v: string | null | undefined) => void;
}

function Field({ s, draft, onChange }: FieldProps) {
  const changed = draft !== undefined;
  const shown = draft === undefined ? s.value : draft === null ? "" : draft;
  const label = (
    <Stack direction="row" spacing={1} alignItems="center">
      <span>{s.label}</span>
    </Stack>
  );
  let control;
  if (s.kind === "bool") {
    const checked = (draft === undefined || draft === null ? s.value : draft) === "true";
    control = (
      <FormControlLabel
        control={<Switch checked={checked} onChange={(e) => onChange(String(e.target.checked))} />}
        label={s.label}
      />
    );
  } else if (s.kind === "enum") {
    control = (
      <TextField select size="small" label={label} value={shown} sx={{ minWidth: 220 }}
        onChange={(e) => onChange(e.target.value)}>
        {(s.options ?? []).map((o) => <MenuItem key={o} value={o}>{o}</MenuItem>)}
      </TextField>
    );
  } else if (s.kind === "secret") {
    const placeholder = draft === "" ? "will be cleared" : s.hasValue ? "•••••••• (set — type to replace)" : "not set";
    control = (
      <TextField size="small" type="password" label={label} autoComplete="new-password"
        value={draft ?? ""} placeholder={placeholder} InputLabelProps={{ shrink: true }}
        sx={{ minWidth: 320 }} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value)} />
    );
  } else {
    control = (
      <TextField size="small" label={label} value={shown} sx={{ minWidth: 320 }}
        onChange={(e) => onChange(e.target.value)} />
    );
  }
  return (
    <Box sx={{ py: 1 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        {control}
        <SourceChip s={s} />
        {changed && <Chip size="small" color="warning" label={draft === null ? "will reset" : "unsaved"} />}
        {s.source === "settings" && draft !== null && (
          <Tooltip title={s.envSet ? `Go back to ${s.env} from the environment` : "Go back to the default"}>
            <Button size="small" onClick={() => onChange(null)}>Reset</Button>
          </Tooltip>
        )}
        {s.kind === "secret" && s.hasValue && draft !== "" && (
          <Button size="small" onClick={() => onChange("")}>Clear</Button>
        )}
        {changed && <Button size="small" onClick={() => onChange(undefined)}>Undo</Button>}
      </Stack>
      <Typography variant="caption" color="text.secondary" component="div" sx={{ mt: 0.5, maxWidth: 760 }}>
        {hint(s)}
      </Typography>
      {s.problem && <Alert severity="warning" sx={{ mt: 1 }}>The saved value is not in effect: {s.problem}</Alert>}
    </Box>
  );
}

// One card of runtime settings: every setting in `group`, edited together and
// saved in one request (the server checks related values together, such as a
// certificate lifetime and its renewal window).
export function RuntimeSettingsCard({ group, title, intro }: { group: string; title: string; intro?: string }) {
  const qc = useQueryClient();
  const { data } = useRuntimeSettings();
  const [drafts, setDrafts] = useState<Record<string, string | null>>({});
  const items = useMemo(() => (data ?? []).filter((s) => s.group === group), [data, group]);
  const save = useMutation({
    mutationFn: () => saveRuntimeSettings(drafts),
    onSuccess: (fresh) => {
      qc.setQueryData(RUNTIME_SETTINGS_KEY, fresh);
      setDrafts({});
    },
  });
  if (items.length === 0) return null;
  const dirty = Object.keys(drafts).length > 0;
  const set = (key: string, v: string | null | undefined) => {
    const next = { ...drafts };
    if (v === undefined) delete next[key]; else next[key] = v;
    setDrafts(next);
  };
  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 2 }}>
      <Typography variant="h6">{title}</Typography>
      {intro && <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{intro}</Typography>}
      {items.map((s) => (
        <Field key={s.key} s={s} draft={s.key in drafts ? drafts[s.key] : undefined} onChange={(v) => set(s.key, v)} />
      ))}
      {save.isError && <Alert severity="error" sx={{ mt: 1 }}>{apiErrorText(save.error, "Could not save.")}</Alert>}
      {save.isSuccess && !dirty && <Alert severity="success" sx={{ mt: 1 }}>Saved. In effect now.</Alert>}
      <Stack direction="row" spacing={1} sx={{ mt: 1 }}>
        <Button variant="contained" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>Save</Button>
        {dirty && <Button onClick={() => setDrafts({})}>Discard changes</Button>}
      </Stack>
    </Paper>
  );
}

// Lists the settings still coming from environment variables and stores their
// values in Settings in one go, so those lines can be deleted from .env without
// anything changing. The values never pass through the browser.
export function EnvironmentSettingsCard() {
  const qc = useQueryClient();
  const { data } = useRuntimeSettings();
  const fromEnv = (data ?? []).filter((s) => s.source === "environment");
  const copy = useMutation({
    mutationFn: copyRuntimeSettingsFromEnvironment,
    onSuccess: () => { void qc.invalidateQueries({ queryKey: RUNTIME_SETTINGS_KEY }); },
  });
  if (!data) return null;
  const copied = copy.data ?? [];
  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 2 }}>
      <Typography variant="h6">Settings from the environment</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
        These settings are still coming from variables in the server's .env file. They work as they are,
        and any of them can be changed on its card. Copying stores their current values here, after which
        the lines can be deleted from .env (and the backend restarted) without anything changing.
      </Typography>
      {fromEnv.length === 0 && copied.length === 0 && (
        <Alert severity="success">None: every setting is either saved here or at its default.</Alert>
      )}
      {fromEnv.length > 0 && (
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap sx={{ mb: 1 }}>
          {fromEnv.map((s) => <Chip key={s.key} size="small" variant="outlined" label={s.env} />)}
        </Stack>
      )}
      {copy.isError && <Alert severity="error" sx={{ mb: 1 }}>{apiErrorText(copy.error, "Could not copy.")}</Alert>}
      {copied.length > 0 && (
        <Alert severity="success" sx={{ mb: 1 }}>
          Copied {copied.length}. These lines can now be deleted from .env: {copied.join(", ")}.
        </Alert>
      )}
      {fromEnv.length > 0 && (
        <Button variant="outlined" disabled={copy.isPending} onClick={() => copy.mutate()}>
          Copy environment values into Settings
        </Button>
      )}
    </Paper>
  );
}
