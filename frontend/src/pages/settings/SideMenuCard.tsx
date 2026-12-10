import { useMemo, useState } from "react";
import {
  Alert, Box, Button, Chip, FormControlLabel, Paper, Stack, Switch, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { getMenuSettings, saveMenuSettings, type MenuSection } from "../../api/menu";
import { useAuthStore } from "../../store/auth";

const MENU_KEY = ["menu-settings"];

// Settings → General → Side menu. The menu shows the core entries every install
// needs; everything else is an optional section turned on here. Hiding a section
// hides its menu entry only: the page still opens from a link, with its usual
// permission check.
export function SideMenuCard() {
  const qc = useQueryClient();
  const loadMe = useAuthStore((s) => s.loadMe);
  const { data } = useQuery({ queryKey: MENU_KEY, queryFn: getMenuSettings });
  const [drafts, setDrafts] = useState<Record<string, boolean>>({});
  const save = useMutation({
    mutationFn: () => saveMenuSettings(drafts),
    onSuccess: async (fresh) => {
      qc.setQueryData(MENU_KEY, fresh);
      setDrafts({});
      await loadMe(); // the sidebar reads /auth/me: refresh it so the change shows now
    },
  });
  const groups = useMemo(() => {
    const out = new Map<string, MenuSection[]>();
    for (const s of data?.sections ?? []) {
      const g = s.group || "Personal";
      out.set(g, [...(out.get(g) ?? []), s]);
    }
    return [...out.entries()];
  }, [data]);
  if (!data) return null;
  const dirty = Object.keys(drafts).length > 0;
  const shown = (s: MenuSection) => (s.key in drafts ? drafts[s.key] : s.shown);
  const toggle = (s: MenuSection, on: boolean) => {
    const next = { ...drafts };
    if (on === s.shown) delete next[s.key]; else next[s.key] = on;
    setDrafts(next);
  };
  const onCount = data.sections.filter(shown).length;

  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 3 }}>
      <Typography variant="h6">Side menu</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, mb: 1.5 }}>
        The menu shows what every install needs. Turn on the other sections you use. Hiding one only
        removes its menu entry: the page still opens from a link, and who may open it does not change.
      </Typography>
      <Typography variant="subtitle2">Always shown</Typography>
      <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap sx={{ mt: 0.5, mb: 2 }}>
        {data.core.map((c) => <Chip key={c} size="small" label={c} />)}
      </Stack>
      <Typography variant="subtitle2">Optional sections ({onCount} of {data.sections.length} shown)</Typography>
      {groups.map(([group, items]) => (
        <Box key={group} sx={{ mt: 1.5 }}>
          <Typography variant="caption" color="text.secondary" sx={{ textTransform: "uppercase", letterSpacing: 0.5 }}>
            {group}
          </Typography>
          {items.map((s) => (
            <Box key={s.key} sx={{ ml: 1 }}>
              <FormControlLabel
                control={<Switch checked={shown(s)} onChange={(e) => toggle(s, e.target.checked)} />}
                label={
                  <span>
                    {s.label}
                    {s.key in drafts && <Chip size="small" color="warning" label="unsaved" sx={{ ml: 1 }} />}
                  </span>
                }
              />
              <Typography variant="caption" color="text.secondary" component="div" sx={{ ml: 6, mt: -0.75, mb: 0.5, maxWidth: 720 }}>
                {s.help}
              </Typography>
            </Box>
          ))}
        </Box>
      ))}
      {save.isError && <Alert severity="error" sx={{ mt: 1 }}>Could not save.</Alert>}
      {save.isSuccess && !dirty && <Alert severity="success" sx={{ mt: 1 }}>Saved. The menu has been updated.</Alert>}
      <Stack direction="row" spacing={1} sx={{ mt: 2 }}>
        <Button variant="contained" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>Save</Button>
        {dirty && <Button onClick={() => setDrafts({})}>Discard changes</Button>}
      </Stack>
    </Paper>
  );
}
