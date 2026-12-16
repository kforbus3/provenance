import { useEffect, useMemo, useRef, useState } from "react";
import BlastRadiusWarning from "../components/BlastRadiusWarning";
import HostDependencies from "../components/HostDependencies";
import HostNetworkExposure from "../components/HostNetworkExposure";
import { formatDateTime } from "../lib/datetime";
import {
  Autocomplete, Box, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle,
  IconButton, Menu, Stack, TextField, Tooltip, Typography,
} from "@mui/material";
import {
  DataGrid, GridToolbarContainer, GridToolbarQuickFilter,
  type GridColDef, type GridRowSelectionModel,
} from "@mui/x-data-grid";
import AddIcon from "@mui/icons-material/Add";
import DeleteIcon from "@mui/icons-material/Delete";
import EditIcon from "@mui/icons-material/Edit";
import RefreshIcon from "@mui/icons-material/Refresh";
import CableIcon from "@mui/icons-material/Cable";
import TerminalIcon from "@mui/icons-material/Terminal";
import DesktopWindowsIcon from "@mui/icons-material/DesktopWindows";
import FolderIcon from "@mui/icons-material/Folder";
import LockPersonIcon from "@mui/icons-material/LockPerson";
import ContentCopyIcon from "@mui/icons-material/ContentCopy";
import InfoOutlinedIcon from "@mui/icons-material/InfoOutlined";
import HealthAndSafetyIcon from "@mui/icons-material/HealthAndSafety";
import MedicalServicesIcon from "@mui/icons-material/MedicalServices";
import { Alert, CircularProgress, List, ListItem, ListItemText, Paper, Snackbar } from "@mui/material";
import { MenuItem, ListItemSecondaryAction, Divider } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  addHostGroup, addHostUser, createHost, deleteHost, enrollHost, finishEnroll,
  getHost, getHostAccess, listHosts, listHostSoftware, nextWGAddress, refreshHostFacts,
  removeHostGroup, removeHostUser, updateHost, setHostMaintenance, clearHostMaintenance, maintenanceActive, rebootSummary,
  clearHostKeyPins, listHostKeyPins, hostKeyMismatch,
  bulkRefreshHosts, bulkHostMaintenance, bulkHostTags, bulkEnrolLogging, listContainerImages,
  type LogEnrolResult,
} from "../api/hosts";
import { listVaultSecrets } from "../api/vault";
import {
  type EnrollmentResult, type EnrollParams, type Host, type HostInput, type HostInventory,
  type ContainerImageScan,
} from "../api/hosts";
import { listGroups, listUsers } from "../api/admin";
import {
  listScanProfiles, listHostScans, startScan, prepareScan, scanReportUrl, fetchScanReport,
  listFindings, previewRemediation, remediate, remediationStatus,
  type HostScan, type ScanFinding,
} from "../api/scans";
import { downloadSupportBundle } from "../api/support";
import { triggerVulnScan } from "../api/vulnscan";
import { listMachines, registerHostForUpdates } from "../api/imaging";
import UpdateIcon from "@mui/icons-material/SystemUpdateAlt";
import { useAuthStore } from "../store/auth";
import { useUIStore } from "../store/ui";
import {
  Checkbox, FormControl, FormControlLabel, FormLabel, Radio, RadioGroup,
} from "@mui/material";
import { WgDownChip, WgOnChip, overlayLabel, wgDegraded, wgHealthy } from "../components/WgStatus";
import { saveBlob } from "../lib/download";
import { migrateLoginAccount } from "../api/enrollmentApi";
import { PostQuantumDialog } from "../components/PostQuantumDialog";

const STATUS_COLOR: Record<string, "success" | "error" | "warning" | "default"> = {
  online: "success",
  offline: "error",
  unknown: "warning",
};

const EMPTY_FORM: HostInput = {
  hostname: "", description: "", environment: "", owner: "",
  address: "", wgAddress: "", sshPort: 22, sshUser: "", tags: [],
  authMethod: "prov_cert", credentialId: null,
  protocol: "ssh", rdpPort: 3389, rdpOptions: {}, options: {},
};

const fmtDate = (value?: string): string => formatDateTime(value);


function rebootTooltip(inv: HostInventory): string {
  return `Installed updates take effect at the next boot. Reboot ${rebootSummary(inv)}`;
}

// SupportBundleButton downloads a host's diagnostics+logs .tar.gz. Generation
// runs over SSH and takes a few seconds, so it shows a spinner and surfaces
// errors in a snackbar.
function SupportBundleButton({ host }: { host: Host }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The collect script runs in full under sudo (sshd -T, auth log, journal,
  // dmidecode), so the backend requires Host.Sudo in addition to Host.Scan.
  const has = useAuthStore((s) => s.has);
  const canCollect = has("Host.Scan") && has("Host.Sudo");
  const onClick = async () => {
    setLoading(true);
    setError(null);
    try {
      await downloadSupportBundle(host.id, host.hostname);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  };
  return (
    <>
      <Tooltip title={canCollect
        ? "Download support bundle (diagnostics + logs)"
        : "Requires Host.Sudo — the bundle collects privileged config and logs"}>
        <span>
          <IconButton size="small" onClick={onClick} disabled={loading || !canCollect}>
            {loading ? <CircularProgress size={16} /> : <MedicalServicesIcon fontSize="small" />}
          </IconButton>
        </span>
      </Tooltip>
      <Snackbar open={!!error} autoHideDuration={6000} onClose={() => setError(null)}>
        <Alert severity="error" onClose={() => setError(null)}>{error}</Alert>
      </Snackbar>
    </>
  );
}

// enrolLoggingMessage turns the enrollment result into what the operator is told.
//
// Exported for test, and pure, because the thing most likely to go wrong here is not
// the request -- it is reporting "Enrolling 6 hosts" when two of them were skipped.
// A partial result that reads as a complete one is worse than an error.
export function enrolLoggingMessage(res: LogEnrolResult): { text: string; sticky: boolean } {
  const skipped = res.skipped ?? [];
  const list = skipped.map((s) => `${s.hostname} (${s.reason})`).join("; ");
  if (res.hostCount === 0) {
    return { text: `Nothing to enroll — ${list || "no eligible hosts selected"}`, sticky: true };
  }
  if (skipped.length > 0) {
    return {
      text: `Enrolling ${res.hostCount} host(s) via “${res.playbook}”; skipped ${list}`,
      sticky: true,
    };
  }
  return {
    text: `Enrolling ${res.hostCount} host(s) into log collection via “${res.playbook}”`,
    sticky: false,
  };
}

// Toolbar combines quick search with the New Host action and a bulk-delete
// button that appears only while rows are selected.
// Mirrors accountName in backend/internal/enrollment/migrateaccount.go, which bounds
// what may be passed to useradd/userdel on a managed host. Checked here for the operator's
// benefit only — the backend rejects independently.
export const ACCOUNT_RE = /^[a-z_][a-z0-9_-]{0,30}$/;

type BulkAction = "scan" | "refresh" | "maintenance" | "tags" | "sendLogs" | "migrateAccount" | "retireOldAccount" | "pqc";

interface ToolbarProps {
  selectedCount: number;
  onNew: () => void;
  onDelete: () => void;
  onRefresh: () => void;
  onBulk: (action: BulkAction) => void;
}

// Teach the DataGrid slotProps about our custom toolbar's extra props.
declare module "@mui/x-data-grid" {
  interface ToolbarPropsOverrides extends ToolbarProps {}
}

export function HostsToolbar({ selectedCount, onNew, onDelete, onRefresh, onBulk }: ToolbarProps) {
  const [bulkEl, setBulkEl] = useState<null | HTMLElement>(null);
  const pick = (a: BulkAction) => { setBulkEl(null); onBulk(a); };
  return (
    <GridToolbarContainer sx={{ p: 1, gap: 1 }}>
      <GridToolbarQuickFilter />
      <Box sx={{ flexGrow: 1 }} />
      {selectedCount > 0 && (
        <>
          <Button size="small" variant="outlined" onClick={(e) => setBulkEl(e.currentTarget)}>
            Bulk actions ({selectedCount})
          </Button>
          <Menu anchorEl={bulkEl} open={Boolean(bulkEl)} onClose={() => setBulkEl(null)}>
            <MenuItem onClick={() => pick("scan")}>Run vulnerability scan</MenuItem>
            <MenuItem onClick={() => pick("refresh")}>Refresh facts</MenuItem>
            <MenuItem onClick={() => pick("maintenance")}>Maintenance…</MenuItem>
            <MenuItem onClick={() => pick("tags")}>Edit tags…</MenuItem>
            <MenuItem onClick={() => pick("sendLogs")}>Send logs to collector</MenuItem>
            <MenuItem onClick={() => pick("migrateAccount")}>Migrate login account (keeps the old one)</MenuItem>
            <MenuItem onClick={() => pick("retireOldAccount")}>Retire the superseded account…</MenuItem>
            <MenuItem onClick={() => pick("pqc")}>Post-quantum policy…</MenuItem>
          </Menu>
          <Button
            color="error"
            size="small"
            startIcon={<DeleteIcon />}
            onClick={onDelete}
          >
            Delete ({selectedCount})
          </Button>
        </>
      )}
      <Tooltip title="Refresh">
        <IconButton size="small" onClick={onRefresh}>
          <RefreshIcon fontSize="small" />
        </IconButton>
      </Tooltip>
      <Button size="small" variant="contained" startIcon={<AddIcon />} onClick={onNew}>
        New Host
      </Button>
    </GridToolbarContainer>
  );
}

// hostToForm maps an existing host onto the editable form payload.
const hostToForm = (h: Host): HostInput => ({
  hostname: h.hostname, description: h.description ?? "", environment: h.environment ?? "",
  owner: h.owner ?? "", address: h.address ?? "", wgAddress: h.wgAddress ?? "",
  sshPort: h.sshPort || 22, sshUser: h.sshUser ?? "", tags: h.tags ?? [],
  authMethod: h.authMethod ?? "prov_cert", credentialId: h.credentialId ?? null,
  protocol: h.protocol ?? "ssh", rdpPort: h.rdpPort || 3389, rdpOptions: h.rdpOptions ?? {},
  options: h.options ?? {},
});

// NewHostDialog collects the create/edit payload; tags are entered as a
// comma-separated list and normalized on submit. When `editHost` is set it edits
// that host in place (e.g. to set a management Address) rather than creating one.
interface NewHostDialogProps {
  open: boolean;
  editHost?: Host | null;
  onClose: () => void;
  onSubmit: (input: HostInput) => void;
  submitting: boolean;
}

// DeleteHostsDialog confirms removal and offers the opt-in host teardown.
//
// Teardown is unchecked by default and deliberately so: it removes Provenance's two
// accounts and its SSH trust from the machine, so on a host where Provenance was the only
// administrative access it is a lockout. Deleting without it leaves the host exactly
// as it is — which is the right default for taking a host out of Provenance's inventory,
// and the wrong one for decommissioning it, hence the choice.
function DeleteHostsDialog({
  hosts, onClose, onConfirm, submitting,
}: {
  hosts: Host[] | null;
  onClose: () => void;
  onConfirm: (teardown: boolean) => void;
  submitting: boolean;
}) {
  const [teardown, setTeardown] = useState(false);
  const open = hosts !== null && hosts.length > 0;
  // Reset the opt-in every time the dialog opens, so it is never inherited from a
  // previous delete.
  useEffect(() => { if (open) setTeardown(false); }, [open]);
  if (!open) return null;

  const enrolled = hosts.filter((h) => h.enrolled);
  const names = hosts.map((h) => h.hostname).join(", ");

  return (
    <Dialog open onClose={submitting ? undefined : onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{hosts.length === 1 ? `Delete ${hosts[0].hostname}?` : `Delete ${hosts.length} hosts?`}</DialogTitle>
      <DialogContent>
        <Typography variant="body2" sx={{ mb: 2 }}>
          {hosts.length === 1
            ? "This removes the host from Provenance — its groups, grants, scans and history."
            : `This removes ${names} from Provenance — their groups, grants, scans and history.`}
        </Typography>
        {/* What else stands on these hosts. Above the teardown opt-in, because it
            changes whether the delete should happen at all rather than how. */}
        <BlastRadiusWarning hostIds={hosts.map((h) => h.id)} />
        {enrolled.length > 0 && (
          <>
            <FormControlLabel
              control={
                <Checkbox
                  checked={teardown}
                  onChange={(e) => setTeardown(e.target.checked)}
                  disabled={submitting}
                />
              }
              label="Also remove Provenance's accounts and SSH trust from the host"
            />
            {teardown ? (
              <Alert severity="warning" sx={{ mt: 1 }}>
                The host will lose the Provenance account with NOPASSWD sudo, the login-only
                account, the trusted CA, the sshd drop-in, and its overlay client and key
                material. On a certificate overlay the client certificate is also revoked, so
                a copy taken off the host beforehand cannot reconnect. <strong>If Provenance is the
                only administrative access to {enrolled.length === 1 ? "this host" : "these hosts"},
                this locks you out.</strong> Your own <code>authorized_keys</code> and any sshd
                configuration Provenance did not write are left alone. A host Provenance cannot reach
                right now is skipped and reported — clean it up with{" "}
                <code>scripts/prov-unenroll.sh</code> on the machine.
              </Alert>
            ) : (
              <Alert severity="info" sx={{ mt: 1 }}>
                Leaving this unchecked keeps the host provisioned: Provenance's accounts, its
                NOPASSWD sudo grant and the trusted CA stay on the machine after it is
                removed from Provenance. Re-enrolling later reuses them.
              </Alert>
            )}
          </>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={submitting}>Cancel</Button>
        <Button
          color="error" variant="contained" disabled={submitting}
          onClick={() => onConfirm(teardown)}
        >
          {submitting ? "Deleting…" : teardown ? "Delete and tear down" : "Delete"}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

function NewHostDialog({ open, editHost, onClose, onSubmit, submitting }: NewHostDialogProps) {
  const isEdit = Boolean(editHost);
  const [form, setForm] = useState<HostInput>(EMPTY_FORM);
  const [tags, setTags] = useState("");
  const { data: vaultSecrets = [] } = useQuery({ queryKey: ["vault-secrets"], queryFn: listVaultSecrets, enabled: open });

  // Prefill from the host when editing; reset to blank when creating.
  useEffect(() => {
    if (!open) return;
    if (editHost) {
      setForm(hostToForm(editHost));
      setTags((editHost.tags ?? []).join(", "));
    } else {
      setForm(EMPTY_FORM);
      setTags("");
    }
  }, [open, editHost]);

  // Show what auto-assignment would pick from the overlay pool. Each transport has
  // its own pool, so the figures shown belong to the deployment's default overlay —
  // the one a host lands on unless the enroll dialog says otherwise.
  const { data: nextWG } = useQuery({
    queryKey: ["next-wg"],
    queryFn: nextWGAddress,
    enabled: open && !isEdit,
  });
  const defaultPlan =
    nextWG?.overlays?.find((p) => p.name === (nextWG?.overlay ?? "wireguard")) ?? nextWG?.overlays?.[0];
  const defaultPlanNext = defaultPlan ? nextWG?.nextAddress?.[defaultPlan.name] : nextWG?.nextWgAddress;

  const set = (key: keyof HostInput) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm((f) => ({ ...f, [key]: e.target.value }));

  const handleSubmit = () => {
    onSubmit({
      ...form,
      sshPort: Number(form.sshPort) || 22,
      rdpPort: Number(form.rdpPort) || 3389,
      tags: tags.split(",").map((t) => t.trim()).filter(Boolean),
    });
  };

  return (
    <Dialog open={open} onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>{isEdit ? `Edit ${editHost?.hostname}` : "New Host"}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <TextField
            label="Hostname" required value={form.hostname}
            onChange={set("hostname")} autoFocus fullWidth
          />
          <TextField label="Description" value={form.description} onChange={set("description")} fullWidth />
          <Stack direction="row" spacing={2}>
            <TextField label="Environment" value={form.environment} onChange={set("environment")} fullWidth />
            <TextField label="Owner" value={form.owner} onChange={set("owner")} fullWidth />
          </Stack>
          <Stack direction="row" spacing={2}>
            <TextField
              label="Address" value={form.address} onChange={set("address")} fullWidth
              helperText="Management address used to reach the host. Leave blank to auto-show the monitored primary IP."
            />
            <TextField
              label="Overlay address" value={form.wgAddress} onChange={set("wgAddress")} fullWidth
              placeholder={defaultPlanNext ? `auto: ${defaultPlanNext}` : "auto-assign"}
              helperText={
                // Each overlay has its own pool, so the figures shown here are the
                // deployment default's — the transport a new host gets unless the
                // enroll dialog is told otherwise.
                nextWG?.exhaustedOverlays?.[defaultPlan?.name ?? "wireguard"]
                  ? `Overlay pool ${defaultPlan?.subnet ?? nextWG?.subnet} exhausted`
                  : defaultPlanNext
                    ? `Leave blank to auto-assign ${defaultPlanNext} from ${defaultPlan?.subnet} (${overlayLabel(defaultPlan?.name)})`
                    : "Leave blank to auto-assign from the overlay pool"
              }
            />
          </Stack>
          <Stack direction="row" spacing={2}>
            <TextField
              label="SSH Port" type="number" value={form.sshPort}
              onChange={set("sshPort")} sx={{ width: 140 }}
            />
            <TextField label="SSH User" value={form.sshUser} onChange={set("sshUser")} fullWidth />
          </Stack>
          <TextField
            label="Tags" helperText="Comma-separated" value={tags}
            onChange={(e) => setTags(e.target.value)} fullWidth
          />
          <Stack direction="row" spacing={2}>
            <TextField select label="Protocol" value={form.protocol ?? "ssh"} fullWidth
              helperText="How operators connect to this host"
              onChange={(e) => setForm((f) => ({
                ...f,
                protocol: e.target.value,
                // RDP requires a vaulted password credential.
                authMethod: e.target.value === "rdp" && (f.authMethod ?? "prov_cert") === "prov_cert"
                  ? "vault_password" : f.authMethod,
              }))}>
              <MenuItem value="ssh">SSH (terminal)</MenuItem>
              <MenuItem value="rdp">RDP (Windows desktop)</MenuItem>
            </TextField>
            {form.protocol === "rdp" && (
              <TextField
                label="RDP Port" type="number" value={form.rdpPort ?? 3389}
                onChange={set("rdpPort")} sx={{ width: 140 }}
              />
            )}
          </Stack>
          <TextField select label="Authentication" value={form.authMethod ?? "prov_cert"} fullWidth
            helperText={form.protocol === "rdp"
              ? "RDP is brokered with a vaulted password credential — the operator never sees it"
              : "How Provenance authenticates to this host"}
            onChange={(e) => setForm((f) => ({ ...f, authMethod: e.target.value, credentialId: e.target.value === "prov_cert" ? null : f.credentialId }))}>
            {form.protocol !== "rdp" && <MenuItem value="prov_cert">Provenance certificate (default)</MenuItem>}
            <MenuItem value="vault_password">Vault credential — password</MenuItem>
            {form.protocol !== "rdp" && <MenuItem value="vault_ssh_key">Vault credential — SSH key</MenuItem>}
          </TextField>
          {form.authMethod && form.authMethod !== "prov_cert" && (
            <TextField select label="Credential" value={form.credentialId ?? ""} fullWidth
              helperText="Injected at connect time — the operator never sees it"
              onChange={(e) => setForm((f) => ({ ...f, credentialId: e.target.value }))}>
              {vaultSecrets.length === 0 && <MenuItem value="" disabled>No accessible credentials — add one in Credentials</MenuItem>}
              {vaultSecrets.map((s) => (
                <MenuItem key={s.id} value={s.id}>
                  {(s.folder ? `${s.folder} / ` : "") + s.name}{s.username ? ` (${s.username})` : ""}
                </MenuItem>
              ))}
            </TextField>
          )}
          {form.protocol === "rdp" && (
            <>
              <Divider textAlign="left"><Typography variant="caption" color="text.secondary">Desktop display & security</Typography></Divider>
              <Stack direction="row" spacing={2}>
                <TextField select label="Security mode" fullWidth
                  value={form.rdpOptions?.security ?? "any"}
                  helperText="Match the host's RDP setting; NLA for locked-down Windows"
                  onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, security: e.target.value } }))}>
                  <MenuItem value="any">Any (negotiate)</MenuItem>
                  <MenuItem value="nla">NLA</MenuItem>
                  <MenuItem value="tls">TLS</MenuItem>
                  <MenuItem value="rdp">RDP (legacy)</MenuItem>
                  <MenuItem value="vmconnect">Hyper-V (vmconnect)</MenuItem>
                </TextField>
                <TextField select label="Color depth" sx={{ width: 160 }}
                  value={form.rdpOptions?.colorDepth ?? 0}
                  onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, colorDepth: Number(e.target.value) } }))}>
                  <MenuItem value={0}>Default</MenuItem>
                  <MenuItem value={8}>8-bit</MenuItem>
                  <MenuItem value={16}>16-bit</MenuItem>
                  <MenuItem value={24}>24-bit</MenuItem>
                  <MenuItem value={32}>32-bit</MenuItem>
                </TextField>
              </Stack>
              <Stack direction="row" spacing={2}>
                <TextField label="Width" type="number" sx={{ width: 120 }}
                  value={form.rdpOptions?.width ?? 0}
                  helperText="0 = fit window"
                  onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, width: Number(e.target.value) } }))} />
                <TextField label="Height" type="number" sx={{ width: 120 }}
                  value={form.rdpOptions?.height ?? 0}
                  helperText="0 = fit window"
                  onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, height: Number(e.target.value) } }))} />
                <TextField label="DPI" type="number" sx={{ width: 120 }}
                  value={form.rdpOptions?.dpi ?? 0}
                  helperText="0 = 96"
                  onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, dpi: Number(e.target.value) } }))} />
                <TextField label="Domain" fullWidth
                  value={form.rdpOptions?.domain ?? ""}
                  placeholder="AD domain (optional)"
                  onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, domain: e.target.value } }))} />
              </Stack>
              <Stack direction="row" spacing={2}>
                <FormControlLabel
                  control={<Checkbox checked={form.rdpOptions?.disableAudio ?? false}
                    onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, disableAudio: e.target.checked } }))} />}
                  label="Disable audio" />
                <FormControlLabel
                  control={<Checkbox checked={form.rdpOptions?.enableTheming ?? false}
                    onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, enableTheming: e.target.checked } }))} />}
                  label="Wallpaper & theming" />
              </Stack>
              <Divider textAlign="left"><Typography variant="caption" color="text.secondary">Clipboard (data transfer — off by default)</Typography></Divider>
              <Stack direction="row" spacing={2}>
                <FormControlLabel
                  control={<Checkbox checked={form.rdpOptions?.clipboardCopy ?? false}
                    onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, clipboardCopy: e.target.checked } }))} />}
                  label="Allow copy (desktop → browser)" />
                <FormControlLabel
                  control={<Checkbox checked={form.rdpOptions?.clipboardPaste ?? false}
                    onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, clipboardPaste: e.target.checked } }))} />}
                  label="Allow paste (browser → desktop)" />
              </Stack>
              <Divider textAlign="left"><Typography variant="caption" color="text.secondary">Drive redirection / file transfer (off by default)</Typography></Divider>
              <FormControlLabel
                control={<Checkbox checked={form.rdpOptions?.enableDrive ?? false}
                  onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, enableDrive: e.target.checked } }))} />}
                label="Enable drive (mounts a Provenance drive in the desktop)" />
              {form.rdpOptions?.enableDrive && (
                <Stack direction="row" spacing={2} sx={{ pl: 4 }}>
                  <FormControlLabel
                    control={<Checkbox checked={form.rdpOptions?.driveUpload ?? false}
                      onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, driveUpload: e.target.checked } }))} />}
                    label="Allow upload (browser → desktop)" />
                  <FormControlLabel
                    control={<Checkbox checked={form.rdpOptions?.driveDownload ?? false}
                      onChange={(e) => setForm((f) => ({ ...f, rdpOptions: { ...f.rdpOptions, driveDownload: e.target.checked } }))} />}
                    label="Allow download (desktop → browser)" />
                </Stack>
              )}
            </>
          )}
          {form.protocol !== "rdp" && (
            <>
              <TextField select label="Device type" sx={{ width: 240 }}
                value={form.options?.deviceType ?? (form.options?.routerOsApi ? "routeros" : "")}
                onChange={(e) => setForm((f) => ({
                  ...f,
                  // Keep the legacy routerOsApi flag in sync so either signal works.
                  options: { ...f.options, deviceType: e.target.value, routerOsApi: e.target.value === "routeros" },
                }))}>
                <MenuItem value="">Generic (Linux / server)</MenuItem>
                <MenuItem value="routeros">MikroTik RouterOS (API)</MenuItem>
              </TextField>
              {(form.options?.deviceType === "routeros" || (form.options?.deviceType == null && form.options?.routerOsApi)) && (
                <Stack direction="row" spacing={2} alignItems="center" sx={{ pl: 1 }}>
                  <TextField label="API port" type="number" sx={{ width: 140 }}
                    value={form.options?.apiPort || 8728}
                    onChange={(e) => setForm((f) => ({ ...f, options: { ...f.options, apiPort: Number(e.target.value) || 8728 } }))} />
                  <Typography variant="caption" color="text.secondary">
                    A playbook run tunnels the API port through the jump host. Enable the <code>api</code> service on the
                    device and attach a <b>password</b> credential — the RouterOS API can't use SSH keys.
                  </Typography>
                </Stack>
              )}
            </>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          variant="contained" onClick={handleSubmit}
          disabled={submitting || form.hostname.trim() === ""}
        >
          {isEdit ? "Save" : "Create"}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

// Host inventory grid: searchable, sortable, paginated, with multi-select bulk
// delete and a create dialog. Theme (light/dark) is inherited from the provider.
export function HostsPage() {
  const qc = useQueryClient();
  // When a federated site is selected, terminal/files launch the hub-proxied
  // routes for that site (the host list itself is already proxied).
  const scope = useUIStore((s) => s.siteScope);
  const launchPrefix = scope ? `/sites/${scope}` : "";
  // Live host.status events (AppLayout) refresh the grid instantly; the interval is a
  // scheduled fallback so status stays current even if the events socket drops.
  const { data, isLoading, refetch } = useQuery({
    queryKey: ["hosts"],
    queryFn: listHosts,
    refetchInterval: 30000,
  });

  const [selection, setSelection] = useState<GridRowSelectionModel>([]);
  const [groupFilter, setGroupFilter] = useState<string[]>([]);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [enrollResult, setEnrollResult] = useState<EnrollmentResult | null>(null);
  const [enrollError, setEnrollError] = useState<string | null>(null);
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [enrollTarget, setEnrollTarget] = useState<Host | null>(null);
  // The transport the in-flight enrollment is provisioning, so the progress dialog
  // can name it. Resolved the same way the backend resolves it: the operator's
  // choice, then what the host is already on. Held separately from enrollTarget
  // because the dialog outlives the choice that started it.
  const [enrollOverlay, setEnrollOverlay] = useState<string | undefined>(undefined);
  const [accessTarget, setAccessTarget] = useState<Host | null>(null);
  const [detailsTarget, setDetailsTarget] = useState<Host | null>(null);
  const [scanTarget, setScanTarget] = useState<Host | null>(null);
  const [editTarget, setEditTarget] = useState<Host | null>(null);
  const [bulkMsg, setBulkMsg] = useState<string | null>(null);
  // A message that must stay on screen: progress while a long sweep runs, and any
  // summary naming hosts that failed. The default 4s is right for "queued 12 scans"
  // and wrong for both of those.
  const [bulkSticky, setBulkSticky] = useState(false);
  // Which half of the account migration the menu asked for. A ref, not state: the
  // mutation reads it when it runs and must not need a re-render first.
  const bulkRemoveOldRef = useRef(false);
  // Read inside the mutation, which runs after the dialog has closed.
  const bulkAccountRef = useRef("prov");
  const [bulkMaintOpen, setBulkMaintOpen] = useState(false);
  const [retireOpen, setRetireOpen] = useState(false);
  const [pqcOpen, setPqcOpen] = useState(false);
  // The account to migrate ONTO. The backend has always accepted any name; this field
  // was missing, which left the action able to target only the default — and therefore a
  // no-op on a fleet already there.
  const [migrateOpen, setMigrateOpen] = useState(false);
  const [migrateAccount, setMigrateAccount] = useState("prov");
  const [bulkTagsOpen, setBulkTagsOpen] = useState(false);

  const selectedIds = selection.map(String);
  const bulkScanMut = useMutation({
    mutationFn: () => triggerVulnScan({ hostIds: selectedIds }),
    onSuccess: (ids) => setBulkMsg(`Started ${ids.length} vulnerability scan(s)`),
    onError: () => setBulkMsg("Bulk scan failed"),
  });
  const bulkRefreshMut = useMutation({
    mutationFn: () => bulkRefreshHosts(selectedIds),
    onSuccess: (n) => setBulkMsg(`Queued a facts refresh on ${n} host(s)`),
    onError: () => setBulkMsg("Bulk refresh failed"),
  });
  // Moving hosts onto a different Provenance login account. Sequential, not
  // parallel: each host's migration opens SSH sessions through the jump host and
  // reloads sshd, and doing fifteen of those at once turns one bad host into a
  // jump-host pile-up. Each host reports its own outcome, so one failure does not
  // hide the others' results.
  // Send logs to collector: one playbook run over the selection. The result is kept on
  // screen when anything was skipped or nothing ran, because a toast that vanishes is
  // no way to learn that four of your six hosts were not enrolled.
  const bulkEnrolLoggingMut = useMutation({
    mutationFn: () => bulkEnrolLogging(selectedIds),
    onSuccess: (res) => {
      const { text, sticky } = enrolLoggingMessage(res);
      setBulkSticky(sticky);
      setBulkMsg(text);
    },
    onError: (err: unknown) => {
      const e = err as { response?: { data?: { error?: string } } };
      setBulkSticky(true);
      setBulkMsg(e.response?.data?.error ?? "Could not start log enrollment");
    },
  });

  const bulkMigrateAccountMut = useMutation({
    // Each host is a real SSH round trip — create the account, prove a certificate
    // login as it, remove the old one — so this takes roughly ten seconds per host
    // and runs sequentially. Without per-host progress the whole sweep looks like a
    // button that did nothing, for minutes.
    mutationFn: async () => {
      const results: { host: string; ok: boolean; detail: string }[] = [];
      const total = selectedIds.length;
      const removeOld = bulkRemoveOldRef.current;
      for (const [i, id] of selectedIds.entries()) {
        const name = data?.hosts?.find((h) => h.id === id)?.hostname ?? String(id);
        setBulkSticky(true);
        setBulkMsg(`Migrating login account ${i + 1}/${total}: ${name}…`);
        try {
          const r = await migrateLoginAccount(id, { user: bulkAccountRef.current, removeOld });
          results.push({
            host: r.host || name,
            ok: true,
            detail: r.migrated ? `${r.from} → ${r.to}` : "already migrated",
          });
        } catch (err) {
          const e = err as { response?: { data?: { error?: string } } };
          results.push({ host: name, ok: false, detail: e.response?.data?.error ?? "failed" });
        }
      }
      return results;
    },
    onSuccess: (results) => {
      const failed = results.filter((r) => !r.ok);
      void qc.invalidateQueries({ queryKey: ["hosts"] });
      if (failed.length === 0) {
        const left = results.filter((r) => r.detail.includes("→")).length;
        if (bulkRemoveOldRef.current) {
          setBulkSticky(false);
          setBulkMsg(`Retired the old account on ${results.length} host(s)`);
        } else {
          // Say that the job is half done. "Migrated N hosts" reads as finished.
          setBulkSticky(true);
          setBulkMsg(
            `Migrated ${left} host(s). The old accounts are still in place — check these hosts ` +
            "are online, then use \u201cRetire the superseded account\u201d.",
          );
        }
        return;
      }
      // Name the hosts that did not move, and keep it on screen. They are unchanged
      // and still reachable on their existing account — nothing is removed until the
      // new account has been proven to work — but the operator has to be able to read
      // which ones and why.
      setBulkSticky(true);
      setBulkMsg(
        `${results.length - failed.length} migrated, ${failed.length} unchanged — ` +
          failed.map((r) => `${r.host}: ${r.detail}`).join("; "),
      );
    },
    onError: (err: unknown) => {
      const e = err as { response?: { data?: { error?: string } } };
      setBulkSticky(true);
      setBulkMsg(e.response?.data?.error ?? "Login-account migration failed");
    },
  });

  const onBulk = (action: BulkAction) => {
    if (action === "sendLogs") bulkEnrolLoggingMut.mutate();
    else if (action === "scan") bulkScanMut.mutate();
    else if (action === "refresh") bulkRefreshMut.mutate();
    else if (action === "maintenance") setBulkMaintOpen(true);
    else if (action === "tags") setBulkTagsOpen(true);
    else if (action === "migrateAccount") { setMigrateAccount("prov"); setMigrateOpen(true); }
    else if (action === "retireOldAccount") setRetireOpen(true);
    else if (action === "pqc") setPqcOpen(true);
  };

  const createMut = useMutation({
    mutationFn: createHost,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["hosts"] });
      setDialogOpen(false);
    },
  });

  const updateMut = useMutation({
    mutationFn: ({ id, input }: { id: string; input: HostInput }) => updateHost(id, input),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["hosts"] });
      setEditTarget(null);
    },
  });

  const enrollMut = useMutation({
    mutationFn: ({ id, params }: { id: string; params: EnrollParams }) => enrollHost(id, params),
    onMutate: () => {
      setEnrollTarget(null);
      setEnrollOpen(true);
      setEnrollResult(null);
      setEnrollError(null);
    },
    onSuccess: (res) => {
      setEnrollResult(res);
      void qc.invalidateQueries({ queryKey: ["hosts"] });
    },
    onError: (err: unknown) => {
      const e = err as { response?: { data?: { error?: string } } };
      setEnrollError(e.response?.data?.error ?? "Enrollment failed.");
    },
  });

  // No-install (ssh-pipe) completion: reuses the enrollment result dialog.
  const finishMut = useMutation({
    mutationFn: ({ id, hostPublicKey }: { id: string; hostPublicKey: string }) => finishEnroll(id, hostPublicKey),
    onMutate: () => {
      setEnrollTarget(null);
      setEnrollOpen(true);
      setEnrollResult(null);
      setEnrollError(null);
    },
    onSuccess: (res) => {
      setEnrollResult(res);
      void qc.invalidateQueries({ queryKey: ["hosts"] });
    },
    onError: (err: unknown) => {
      const e = err as { response?: { data?: { error?: string } } };
      setEnrollError(e.response?.data?.error ?? "Finish failed.");
    },
  });

  // Deleting is confirmed rather than immediate, because the dialog is where the
  // opt-in host teardown lives — and teardown is not undoable.
  const [deleteTargets, setDeleteTargets] = useState<Host[] | null>(null);
  const [teardownReport, setTeardownReport] = useState<string[] | null>(null);
  const deleteMut = useMutation({
    mutationFn: async ({ hosts, teardown }: { hosts: Host[]; teardown: boolean }) => {
      // Sequential, not Promise.all: each teardown holds an SSH connection to its
      // host while it starts, and firing a whole selection at once would stampede
      // the jump host's sshd the way the monitor sweep once did.
      const failures: string[] = [];
      for (const h of hosts) {
        try {
          const res = await deleteHost(h.id, teardown);
          if (res.teardownRequested && !res.teardownStarted) {
            failures.push(`${h.hostname}: ${res.teardownError ?? "teardown did not start"}`);
          } else if (res.overlayError) {
            // The host cleaned up, but its peer is still on the hub — the tunnel can
            // keep handshaking, so this is not something to leave in a log line.
            failures.push(`${h.hostname}: overlay peer not retired on the jump host — ${res.overlayError}`);
          }
          if (res.revokeError) {
            // Worse than a leftover file: the certificate still authenticates, so a
            // copy taken off the host before it was wiped can rejoin the overlay.
            failures.push(`${h.hostname}: overlay certificate NOT revoked — ${res.revokeError}`);
          }
        } catch (e) {
          failures.push(`${h.hostname}: ${(e as Error).message}`);
        }
      }
      return failures;
    },
    onSuccess: (failures) => {
      setTeardownReport(failures.length > 0 ? failures : null);
      setDeleteTargets(null);
      void qc.invalidateQueries({ queryKey: ["hosts"] });
      setSelection([]);
    },
  });

  const columns = useMemo<GridColDef<Host>[]>(() => [
    { field: "hostname", headerName: "Hostname", minWidth: 160, flex: 1 },
    { field: "description", headerName: "Description", minWidth: 180, flex: 1 },
    { field: "environment", headerName: "Environment", minWidth: 130 },
    { field: "owner", headerName: "Owner", minWidth: 130 },
    {
      field: "address", headerName: "Address", minWidth: 160,
      // Fall back to the monitor-collected primary IP when no management address
      // is set, so a host enrolled by hostname still shows an IP. It refreshes on
      // each monitoring sweep, so it tracks DHCP changes; a user-set address wins.
      renderCell: (params) => {
        const explicit = params.row.address as string | undefined;
        if (explicit) return explicit;
        const auto = params.row.metrics?.primaryIp as string | undefined;
        return auto ? (
          <Tooltip title="Auto-detected from monitoring — the host's current primary IP (tracks DHCP)">
            <span style={{ opacity: 0.75 }}>{auto} <em style={{ fontSize: 11 }}>(auto)</em></span>
          </Tooltip>
        ) : "";
      },
    },
    {
      field: "wgAddress", headerName: "WG Address", minWidth: 160,
      renderCell: (params) => (
        <Stack direction="row" spacing={0.5} alignItems="center">
          <span>{params.row.wgAddress || "—"}</span>
          {wgDegraded(params.row) && <WgDownChip overlay={params.row.overlay} />}
          {wgHealthy(params.row) && <WgOnChip overlay={params.row.overlay} />}
        </Stack>
      ),
    },
    {
      field: "sshVersion", headerName: "SSH Version", minWidth: 130,
      valueGetter: (_v, row) => row.inventory?.sshVersion ?? "",
    },
    {
      field: "status", headerName: "Status", minWidth: 150, sortable: true,
      valueGetter: (_v, row) => row.status?.status ?? "unknown",
      renderCell: (params) => {
        const s = String(params.value ?? "unknown");
        return (
          <Stack direction="row" spacing={0.5} alignItems="center">
            <Chip size="small" label={s} color={STATUS_COLOR[s] ?? "default"} />
            {wgDegraded(params.row) && <WgDownChip overlay={params.row.overlay} />}
            {maintenanceActive(params.row) && (
              <Tooltip title="In maintenance — alerts silenced">
                <Chip size="small" label="maint" color="warning" variant="outlined" />
              </Tooltip>
            )}
            {params.row.inventory?.rebootRequired && (
              <Tooltip title={rebootTooltip(params.row.inventory)}>
                <Chip size="small" label="reboot" color="info" variant="outlined" />
              </Tooltip>
            )}
          </Stack>
        );
      },
    },
    {
      field: "latency", headerName: "Latency", minWidth: 110, type: "number",
      valueGetter: (_v, row) => row.status?.latencyMs ?? null,
      valueFormatter: (value) => (value == null ? "—" : `${value} ms`),
    },
    {
      field: "tags", headerName: "Tags", minWidth: 180, flex: 1, sortable: false,
      valueGetter: (_v, row) => (row.tags ?? []).join(", "),
      renderCell: (params) => (
        <Stack direction="row" spacing={0.5} sx={{ flexWrap: "wrap", py: 0.5 }}>
          {(params.row.tags ?? []).map((t) => (
            <Chip key={t} size="small" label={t} variant="outlined" />
          ))}
        </Stack>
      ),
    },
    {
      field: "groups", headerName: "Groups", minWidth: 160, sortable: false,
      valueGetter: (_v, row) => (row.groups ?? []).join(", "),
      renderCell: (params) => (
        <Stack direction="row" spacing={0.5} sx={{ flexWrap: "wrap", py: 0.5 }}>
          {(params.row.groups ?? []).map((g) => (
            <Chip key={g} size="small" label={g} />
          ))}
        </Stack>
      ),
    },
    {
      field: "lastSeen", headerName: "Last Seen", minWidth: 180,
      valueGetter: (_v, row) => row.status?.checkedAt ?? "",
      valueFormatter: (value) => fmtDate(value ? String(value) : undefined),
    },
    {
      field: "actions", headerName: "Actions", width: 326, sortable: false, filterable: false,
      renderCell: (params) => (
        <Stack direction="row" spacing={0.5}>
          <Tooltip title="Host details">
            <IconButton size="small" onClick={() => setDetailsTarget(params.row)}>
              <InfoOutlinedIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          <Tooltip title="Edit host (address, SSH user/port, tags)">
            <IconButton size="small" onClick={() => setEditTarget(params.row)}>
              <EditIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          {/* Scan (OpenSCAP) and support bundle run over SSH — not applicable to RDP hosts. */}
          {params.row.protocol !== "rdp" && (
            <>
              <Tooltip title="Security scan (OpenSCAP)">
                <IconButton size="small" onClick={() => setScanTarget(params.row)}>
                  <HealthAndSafetyIcon fontSize="small" />
                </IconButton>
              </Tooltip>
              <SupportBundleButton host={params.row} />
            </>
          )}
          {params.row.protocol === "rdp" ? (
            <Tooltip title="Open Windows desktop (RDP) in a new tab">
              <IconButton
                size="small" color="primary"
                onClick={() => window.open(`/desktop/${params.row.id}`, "_blank", "noopener")}
              >
                <DesktopWindowsIcon fontSize="small" />
              </IconButton>
            </Tooltip>
          ) : (
            <>
              <Tooltip title="Open terminal in a new tab">
                <IconButton
                  size="small" color="primary"
                  onClick={() => window.open(`${launchPrefix}/terminals/${params.row.id}`, "_blank", "noopener")}
                >
                  <TerminalIcon fontSize="small" />
                </IconButton>
              </Tooltip>
              <Tooltip title="Browse files (SFTP) in a new tab">
                <IconButton
                  size="small"
                  onClick={() => window.open(`${launchPrefix}/files/${params.row.id}`, "_blank", "noopener")}
                >
                  <FolderIcon fontSize="small" />
                </IconButton>
              </Tooltip>
            </>
          )}
          <Tooltip title="Manage access (groups & users)">
            <IconButton size="small" onClick={() => setAccessTarget(params.row)}>
              <LockPersonIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          {/* SSH hosts enroll via a bash script; RDP (Windows) hosts via a PowerShell
              WireGuard script — both join the host to the overlay for remote reach.
              Which overlay an SSH host joins is a per-host choice in the dialog, so
              these labels must not promise one. */}
          <Tooltip title={params.row.enrolled
            ? `Re-enroll (${overlayLabel(params.row.overlay)}, or switch overlay)`
            : params.row.protocol === "rdp"
              ? "Enroll on the overlay (Windows / WireGuard)"
              : "Enroll (provision the VPN overlay)"}>
            <span>
              <IconButton
                size="small"
                color={params.row.enrolled ? "success" : "primary"}
                disabled={enrollMut.isPending}
                onClick={() => setEnrollTarget(params.row)}
              >
                <CableIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
          <Tooltip title="Delete host">
            <IconButton
              size="small" color="error"
              onClick={() => setDeleteTargets([params.row])}
            >
              <DeleteIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        </Stack>
      ),
    },
  ], [enrollMut, launchPrefix]);

  const allHosts = data?.hosts ?? [];
  const groupOptions = Array.from(new Set(allHosts.flatMap((h) => h.groups ?? []))).sort();
  const rows = groupFilter.length
    ? allHosts.filter((h) => (h.groups ?? []).some((g) => groupFilter.includes(g)))
    : allHosts;

  return (
    <Box>
      <Typography variant="h5" gutterBottom>
        Host Inventory
      </Typography>
      {groupOptions.length > 0 && (
        <Autocomplete
          multiple size="small" options={groupOptions} value={groupFilter}
          onChange={(_, v) => setGroupFilter(v)} sx={{ mb: 1.5, maxWidth: 480 }}
          renderInput={(params) => <TextField {...params} label="Filter by group" />}
        />
      )}
      <Box sx={{ width: "100%", height: "calc(100vh - 230px)" }}>
        <DataGrid<Host>
          rows={rows}
          columns={columns}
          loading={isLoading || deleteMut.isPending}
          getRowId={(row) => row.id}
          checkboxSelection
          disableRowSelectionOnClick
          rowSelectionModel={selection}
          onRowSelectionModelChange={setSelection}
          pageSizeOptions={[10, 25, 50, 100]}
          initialState={{
            pagination: { paginationModel: { pageSize: 25, page: 0 } },
            // Keep the default view simple: the essentials for finding a host and
            // connecting. The rest are one click away in the column menu.
            columns: {
              columnVisibilityModel: {
                owner: false, wgAddress: false, sshVersion: false,
                latency: false, groups: false,
              },
            },
          }}
          getRowHeight={() => "auto"}
          slots={{ toolbar: HostsToolbar }}
          slotProps={{
            toolbar: {
              selectedCount: selection.length,
              onNew: () => setDialogOpen(true),
              onDelete: () => setDeleteTargets(
                allHosts.filter((h) => selection.map(String).includes(h.id)),
              ),
              onRefresh: () => void refetch(),
              onBulk,
            },
          }}
          sx={{ "& .MuiDataGrid-cell": { alignItems: "flex-start", py: 0.5 } }}
        />
      </Box>
      {/* key forces a fresh component (and fresh form state) on each open, so a
          previous host's typed values never bleed into the next. */}
      <DeleteHostsDialog
        hosts={deleteTargets}
        submitting={deleteMut.isPending}
        onClose={() => setDeleteTargets(null)}
        onConfirm={(teardown) => deleteMut.mutate({ hosts: deleteTargets ?? [], teardown })}
      />
      {teardownReport && (
        <Dialog open onClose={() => setTeardownReport(null)} maxWidth="sm" fullWidth>
          <DialogTitle>Deleted, but teardown did not run everywhere</DialogTitle>
          <DialogContent>
            <Alert severity="warning" sx={{ mb: 2 }}>
              These hosts were removed from Provenance, but part of the teardown did not complete.
              A host Provenance could not reach still carries the Provenance account with NOPASSWD sudo —
              run <code>scripts/prov-unenroll.sh</code> on the machine. A host whose overlay
              peer could not be retired can still reach the jump host over its tunnel — remove
              the peer there, or re-run the delete once the jump host is reachable.
            </Alert>
            <Stack spacing={0.5}>
              {teardownReport.map((line) => (
                <Typography key={line} variant="body2" sx={{ fontFamily: "monospace", fontSize: 13 }}>
                  {line}
                </Typography>
              ))}
            </Stack>
          </DialogContent>
          <DialogActions>
            <Button onClick={() => setTeardownReport(null)}>Close</Button>
          </DialogActions>
        </Dialog>
      )}
      <NewHostDialog
        key={dialogOpen ? "new-open" : "new-closed"}
        open={dialogOpen}
        onClose={() => setDialogOpen(false)}
        onSubmit={(input) => createMut.mutate(input)}
        submitting={createMut.isPending}
      />
      <NewHostDialog
        key={editTarget?.id ?? "edit-none"}
        open={Boolean(editTarget)}
        editHost={editTarget}
        onClose={() => setEditTarget(null)}
        onSubmit={(input) => editTarget && updateMut.mutate({ id: editTarget.id, input })}
        submitting={updateMut.isPending}
      />
      <EnrollCredsDialog
        key={enrollTarget?.id ?? "enroll-none"}
        host={enrollTarget}
        onClose={() => setEnrollTarget(null)}
        onSubmit={(params, resolvedOverlay) => {
          if (!enrollTarget) return;
          setEnrollOverlay(resolvedOverlay);
          enrollMut.mutate({ id: enrollTarget.id, params });
        }}
        onPipeFinish={(hostPublicKey, resolvedOverlay) => {
          if (!enrollTarget) return;
          setEnrollOverlay(resolvedOverlay);
          finishMut.mutate({ id: enrollTarget.id, hostPublicKey });
        }}
      />
      <EnrollDialog
        open={enrollOpen}
        pending={enrollMut.isPending || finishMut.isPending}
        result={enrollResult}
        error={enrollError}
        overlay={enrollOverlay}
        onClose={() => setEnrollOpen(false)}
      />
      <HostAccessDialog key={accessTarget?.id ?? "access-none"} host={accessTarget} onClose={() => setAccessTarget(null)} />

      <HostDetailsDialog key={detailsTarget?.id ?? "details-none"} host={detailsTarget} onClose={() => setDetailsTarget(null)} />

      <HostScanDialog key={scanTarget?.id ?? "scan-none"} host={scanTarget} onClose={() => setScanTarget(null)} />

      <BulkMaintenanceDialog
        open={bulkMaintOpen} count={selectedIds.length}
        onClose={() => setBulkMaintOpen(false)}
        onApply={async (minutes) => {
          try {
            const n = await bulkHostMaintenance(selectedIds, minutes);
            setBulkMsg(minutes > 0 ? `Put ${n} host(s) in maintenance` : `Cleared maintenance on ${n} host(s)`);
            void qc.invalidateQueries({ queryKey: ["hosts"] });
          } catch { setBulkMsg("Bulk maintenance failed"); }
          setBulkMaintOpen(false);
        }}
      />
      {/* Deleting an account is the irreversible half, so it is confirmed rather
          than just clicked. A real dialog rather than window.confirm, because
          what else stands on these hosts belongs in the decision: losing access
          to a host that carries fourteen others is not the same as losing access
          to a leaf. */}
      <Dialog open={migrateOpen} onClose={() => setMigrateOpen(false)} maxWidth="sm" fullWidth>
          <DialogTitle>Migrate login account on {selectedIds.length} host(s)</DialogTitle>
          <DialogContent>
            <Typography variant="body2" sx={{ mb: 2 }}>
              Creates the account, proves a certificate login as it, then records it — in that
              order. The account each host uses now is left in place, so a failure at any point
              leaves the host reachable exactly as it is. Hosts already on this account are skipped.
            </Typography>
            <TextField
              autoFocus
              fullWidth
              label="Account"
              value={migrateAccount}
              onChange={(e) => setMigrateAccount(e.target.value)}
              error={migrateAccount !== "" && !ACCOUNT_RE.test(migrateAccount)}
              helperText="Lowercase letter or underscore first, then letters, digits, underscore or hyphen."
            />
          </DialogContent>
          <DialogActions>
            <Button onClick={() => setMigrateOpen(false)}>Cancel</Button>
            <Button
              disabled={!ACCOUNT_RE.test(migrateAccount)}
              onClick={() => {
                setMigrateOpen(false);
                bulkRemoveOldRef.current = false;
                bulkAccountRef.current = migrateAccount;
                bulkMigrateAccountMut.mutate();
              }}
            >
              Migrate
            </Button>
          </DialogActions>
        </Dialog>
        {pqcOpen && (
          <PostQuantumDialog
            open
            onClose={() => setPqcOpen(false)}
            hosts={allHosts
              .filter((h) => selectedIds.includes(h.id))
              .map((h) => ({ id: h.id, hostname: h.hostname }))}
          />
        )}
        <Dialog open={retireOpen} onClose={() => setRetireOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Retire the superseded account on {selectedIds.length} host(s)?</DialogTitle>
        <DialogContent>
          <Alert severity="warning" sx={{ mb: 2 }}>
            Only do this once those hosts show online on their new account. This cannot be
            undone, and on a host you reach by that same account it removes your own access.
          </Alert>
          <BlastRadiusWarning hostIds={selectedIds} />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRetireOpen(false)}>Cancel</Button>
          <Button
            color="error"
            onClick={() => {
              setRetireOpen(false);
              bulkRemoveOldRef.current = true;
                bulkAccountRef.current = "prov";
              bulkMigrateAccountMut.mutate();
            }}
          >
            Retire account
          </Button>
        </DialogActions>
      </Dialog>
      <BulkTagsDialog
        open={bulkTagsOpen} count={selectedIds.length}
        onClose={() => setBulkTagsOpen(false)}
        onApply={async (add, remove) => {
          try {
            const n = await bulkHostTags(selectedIds, { add, remove });
            setBulkMsg(`Updated tags on ${n} host(s)`);
            void qc.invalidateQueries({ queryKey: ["hosts"] });
          } catch { setBulkMsg("Bulk tag update failed"); }
          setBulkTagsOpen(false);
        }}
      />
      <Snackbar
        open={!!bulkMsg} autoHideDuration={bulkSticky ? null : 4000}
        onClose={() => { setBulkMsg(null); setBulkSticky(false); }}
        anchorOrigin={{ vertical: "bottom", horizontal: "center" }}
      >
        <Alert severity={bulkSticky ? "warning" : "info"}
               onClose={() => { setBulkMsg(null); setBulkSticky(false); }}>{bulkMsg}</Alert>
      </Snackbar>
    </Box>
  );
}

// BulkMaintenanceDialog silences (or clears) alerts on the selected hosts.
function BulkMaintenanceDialog({
  open, count, onClose, onApply,
}: { open: boolean; count: number; onClose: () => void; onApply: (minutes: number) => void }) {
  const [minutes, setMinutes] = useState(60);
  return (
    <Dialog open={open} onClose={onClose} fullWidth maxWidth="xs">
      <DialogTitle>Maintenance — {count} host(s)</DialogTitle>
      <DialogContent>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Silence offline / updates-pending / scan-failure alerts on the selected hosts while you
          patch or reboot them, or clear an active window.
        </Typography>
        <TextField
          select fullWidth size="small" label="Silence for" value={minutes}
          onChange={(e) => setMinutes(Number(e.target.value))}
        >
          <MenuItem value={60}>1 hour</MenuItem>
          <MenuItem value={240}>4 hours</MenuItem>
          <MenuItem value={480}>8 hours</MenuItem>
          <MenuItem value={1440}>24 hours</MenuItem>
        </TextField>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button color="warning" onClick={() => onApply(0)}>Clear maintenance</Button>
        <Button variant="contained" onClick={() => onApply(minutes)}>Silence</Button>
      </DialogActions>
    </Dialog>
  );
}

// BulkTagsDialog adds and/or removes tags across the selected hosts.
function BulkTagsDialog({
  open, count, onClose, onApply,
}: { open: boolean; count: number; onClose: () => void; onApply: (add: string[], remove: string[]) => void }) {
  const [add, setAdd] = useState("");
  const [remove, setRemove] = useState("");
  const parse = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
  const addTags = parse(add);
  const removeTags = parse(remove);
  return (
    <Dialog open={open} onClose={onClose} fullWidth maxWidth="xs">
      <DialogTitle>Edit tags — {count} host(s)</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <TextField
            label="Add tags" size="small" fullWidth value={add}
            onChange={(e) => setAdd(e.target.value)}
            helperText="Comma- or newline-separated"
          />
          <TextField
            label="Remove tags" size="small" fullWidth value={remove}
            onChange={(e) => setRemove(e.target.value)}
            helperText="Comma- or newline-separated"
          />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          variant="contained"
          disabled={addTags.length === 0 && removeTags.length === 0}
          onClick={() => onApply(addTags, removeTags)}
        >
          Apply
        </Button>
      </DialogActions>
    </Dialog>
  );
}

function scanColor(s: string): "default" | "success" | "error" | "warning" | "info" {
  if (s === "completed") return "success";
  if (s === "failed") return "error";
  if (s === "running") return "info";
  return "warning";
}

// HostScanDialog runs OpenSCAP scans and lists their reports. Profiles are
// discovered from the host on open; scans run in the background (the list polls
// while any is active). Reports are viewed in a sandboxed iframe or downloaded.
function HostScanDialog({ host, onClose }: { host: Host | null; onClose: () => void }) {
  const qc = useQueryClient();
  const hostId = host?.id ?? "";
  const token = useAuthStore((s) => s.accessToken) ?? "";
  // Applying remediation runs the generated fix script as root on the host, so the
  // backend requires Host.Sudo alongside Host.Remediate. Mirror that here or the
  // button offers an action that can only 403.
  const has = useAuthStore((s) => s.has);
  const canRemediate = has("Host.Remediate") && has("Host.Sudo");
  const [profile, setProfile] = useState("");
  const [skipExpensive, setSkipExpensive] = useState(false);
  const [skipRulesText, setSkipRulesText] = useState("");
  const [reportId, setReportId] = useState<string | null>(null);
  const [remediateScan, setRemediateScan] = useState<HostScan | null>(null);

  const { data: prof, isLoading: profLoading } = useQuery({
    queryKey: ["scan-profiles", hostId],
    queryFn: () => listScanProfiles(hostId),
    enabled: Boolean(host),
    retry: false,
    // Poll while the scanner is installing so profiles appear when it's ready.
    refetchInterval: (q) => ((q.state.data as { installing?: boolean } | undefined)?.installing ? 6000 : false),
  });

  const { data: scans = [] } = useQuery({
    queryKey: ["host-scans", hostId],
    queryFn: () => listHostScans(hostId),
    enabled: Boolean(host),
    refetchInterval: (q) => {
      const list = q.state.data as HostScan[] | undefined;
      return list?.some((s) => s.status === "pending" || s.status === "running") ? 4000 : false;
    },
  });

  // A completed scan also installs the scanner, so refresh the profile list then.
  const completedCount = scans.filter((s) => s.status === "completed").length;
  useEffect(() => {
    if (completedCount > 0) void qc.invalidateQueries({ queryKey: ["scan-profiles", hostId] });
  }, [completedCount, hostId, qc]);

  const prepareMut = useMutation({
    mutationFn: () => prepareScan(hostId),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["scan-profiles", hostId] }),
  });

  const runMut = useMutation({
    mutationFn: () => startScan(hostId, profile, {
      skipExpensiveFsRules: skipExpensive,
      skipRules: skipRulesText.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
    }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["host-scans", hostId] }),
  });

  return (
    <>
      <Dialog open={Boolean(host)} onClose={onClose} fullWidth maxWidth="md">
        <DialogTitle>Security scan · {host?.hostname}</DialogTitle>
        <DialogContent dividers>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
            Runs an OpenSCAP compliance scan over SSH and stores an HTML report. The scanner is
            installed automatically if missing, so the first scan on a host can take several minutes.
          </Typography>
          <Stack direction="row" spacing={2} alignItems="flex-start" sx={{ mb: 1 }}>
            <TextField
              select size="small" label="Profile" value={profile}
              onChange={(e) => setProfile(e.target.value)} sx={{ flexGrow: 1 }}
              helperText={profLoading ? "Loading profiles from host…" : prof ? `${prof.profiles.length} profiles available` : undefined}
            >
              <MenuItem value="">Standard (default)</MenuItem>
              {prof?.profiles.map((p) => (
                <MenuItem key={p.id} value={p.id}>{p.title || p.id}</MenuItem>
              ))}
            </TextField>
            <Button variant="contained" sx={{ mt: 0.5 }} disabled={!host || runMut.isPending} onClick={() => runMut.mutate()}>
              {runMut.isPending ? "Starting…" : "Run scan"}
            </Button>
          </Stack>

          <FormControlLabel
            control={<Checkbox size="small" checked={skipExpensive} onChange={(e) => setSkipExpensive(e.target.checked)} />}
            label="Skip slow filesystem rules (home-dir / world-writable / SUID audits)"
          />
          <Typography variant="caption" color="text.secondary" sx={{ display: "block", mb: 1, ml: 4, mt: -0.5 }}>
            Much faster on hosts with many files; those rules are excluded from this scan and its score.
          </Typography>
          <TextField
            size="small" fullWidth label="Also skip these rule IDs (optional, comma/space separated)"
            value={skipRulesText} onChange={(e) => setSkipRulesText(e.target.value)} sx={{ mb: 1 }}
            placeholder="xccdf_org.ssgproject.content_rule_…"
          />

          {/* The picker needs the scanner installed AND content matching the host OS. */}
          {prof && (!prof.installed || !prof.exact) && (
            prof.installing || prepareMut.isPending ? (
              <Alert severity="info" icon={<CircularProgress size={18} />} sx={{ mb: 2 }}>
                {prof.installed
                  ? "Provisioning SCAP content matching this host's OS… the profile list updates when it's ready."
                  : "Installing OpenSCAP on the host… the profile list populates when it's ready (first install can take a few minutes)."}
                {" "}You can also run the default profile now.
              </Alert>
            ) : (
              <Alert severity="info" sx={{ mb: 2 }} action={
                <Button color="inherit" size="small" onClick={() => prepareMut.mutate()}>
                  {prof.installed ? "Provision content" : "Install scanner"}
                </Button>
              }>
                {prof.installed
                  ? "This host's OS is newer than its installed SCAP content, so only older-version profiles are shown. Provision matching content to scan against the right benchmark."
                  : "OpenSCAP isn't installed on this host yet, so only the default profile is available. Install it to choose a specific profile, or just run the default."}
              </Alert>
            )
          )}
          {runMut.isError && <Alert severity="error" sx={{ mb: 2 }}>Could not start the scan.</Alert>}

          <Typography variant="overline" color="text.secondary">History</Typography>
          <Stack spacing={1} sx={{ mt: 0.5 }}>
            {scans.map((s) => (
              <ScanRow key={s.id} scan={s} token={token} onView={() => setReportId(s.id)}
                onRemediate={canRemediate ? () => setRemediateScan(s) : undefined} />
            ))}
            {scans.length === 0 && <Typography variant="body2" color="text.secondary">No scans yet.</Typography>}
          </Stack>
        </DialogContent>
        <DialogActions><Button onClick={onClose}>Close</Button></DialogActions>
      </Dialog>
      <ScanReportViewer scanId={reportId} token={token} onClose={() => setReportId(null)} />
      <RemediateDialog
        key={remediateScan?.id ?? "rem-none"} scan={remediateScan}
        onClose={() => setRemediateScan(null)}
        onApplied={() => void qc.invalidateQueries({ queryKey: ["host-scans", hostId] })}
      />
    </>
  );
}

function ScanRow({ scan, token, onView, onRemediate }: {
  scan: HostScan; token: string; onView: () => void; onRemediate?: () => void;
}) {
  const active = scan.status === "pending" || scan.status === "running";
  return (
    <Paper variant="outlined" sx={{ p: 1.5 }}>
      <Stack direction="row" alignItems="center" spacing={1.5}>
        <Chip size="small" label={scan.status} color={scanColor(scan.status)} />
        <Box sx={{ flexGrow: 1, minWidth: 0 }}>
          <Typography variant="body2" noWrap>{scan.profileTitle || scan.profile || "Standard profile"}</Typography>
          <Typography variant="caption" color="text.secondary" noWrap sx={{ display: "block" }}>
            {fmtDate(scan.createdAt)}{scan.scheduled ? " · scheduled" : scan.requester ? ` · ${scan.requester}` : ""}
            {scan.benchmark ? ` · ${scan.benchmark.split("/").pop()}` : ""}
            {scan.skipRules && scan.skipRules.length > 0 ? ` · ${scan.skipRules.length} rules skipped` : ""}
          </Typography>
        </Box>
        {active && <CircularProgress size={18} />}
        {scan.status === "failed" && (
          <Tooltip title={scan.error || "failed"}>
            <Typography variant="caption" color="error" sx={{ maxWidth: 200 }} noWrap>{scan.error || "failed"}</Typography>
          </Tooltip>
        )}
        {scan.status === "completed" && (
          <Stack direction="row" spacing={1.5} alignItems="center">
            <Box sx={{ textAlign: "right" }}>
              <Typography variant="body2">{scan.score != null ? `${Math.round(scan.score)}%` : "—"}</Typography>
              <Typography variant="caption" color="text.secondary">
                <span style={{ color: "#2e7d32" }}>{scan.passCount} pass</span>
                {" · "}
                <span style={{ color: "#c62828" }}>{scan.failCount} fail</span>
              </Typography>
            </Box>
            <Button size="small" onClick={onView}>View</Button>
            <Button size="small" component="a" href={scanReportUrl(scan.id, token, true)}>Download</Button>
            {onRemediate && scan.failCount > 0 && (
              <Button size="small" color="warning" onClick={onRemediate}>Remediate</Button>
            )}
          </Stack>
        )}
      </Stack>
    </Paper>
  );
}

// RemediateDialog lists a scan's failed rules, lets an admin select which to fix,
// preview the exact bash, and apply (with an extra confirm for rules that could
// cut off Provenance's own access). It then polls the run and shows the re-scan score.
function RemediateDialog({ scan, onClose, onApplied }: {
  scan: HostScan | null; onClose: () => void; onApplied: () => void;
}) {
  const scanId = scan?.id ?? "";
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [confirm, setConfirm] = useState(false);
  const [confirmCP, setConfirmCP] = useState(false);
  const [preview, setPreview] = useState<string | null>(null);
  const [run, setRun] = useState<{ status: string; exitCode?: number; output?: string; rescanId?: string; error?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ["scan-findings", scanId],
    queryFn: () => listFindings(scanId),
    enabled: Boolean(scan),
    retry: false,
  });
  const findings = data?.findings ?? [];
  const controlPlane = Boolean(data?.controlPlane);

  const selectedIds = [...selected];
  const anyImpacting = findings.some((f) => selected.has(f.ruleId) && f.accessImpacting);
  const toggle = (id: string) => setSelected((s) => {
    const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n;
  });

  async function doPreview() {
    setError(null); setPreview(null); setBusy(true);
    try { setPreview(await previewRemediation(scanId, selectedIds)); }
    catch { setError("Could not generate the preview."); }
    finally { setBusy(false); }
  }

  async function apply() {
    setError(null); setBusy(true); setRun({ status: "running" });
    try {
      const rec = await remediate(scanId, selectedIds, confirm, confirmCP);
      for (let i = 0; i < 200; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        const st = await remediationStatus(rec.id);
        if (st.status !== "pending" && st.status !== "running") { setRun(st); onApplied(); break; }
      }
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { error?: string } } })?.response?.data?.error;
      setError(msg || "Remediation failed to start.");
      setRun(null);
    } finally { setBusy(false); }
  }

  return (
    <Dialog open={Boolean(scan)} onClose={onClose} fullWidth maxWidth="md">
      <DialogTitle>Remediate failures · {scan?.profileTitle || scan?.profile}</DialogTitle>
      <DialogContent dividers>
        <Alert severity="warning" sx={{ mb: 2 }}>
          Remediation <b>changes this host's configuration</b>. Rules marked <b>⚠ access-impacting</b>
          (SSH, firewall, account lockout) can cut off Provenance's own access — review the preview and
          apply with care.
        </Alert>
        {controlPlane && (
          <Alert severity="error" sx={{ mb: 2 }}>
            This is a <b>Provenance control-plane host</b>. Hardening it can lock Provenance out of the entire
            fleet — for example, an <code>ip_forward</code> or <code>rp_filter</code> sysctl can break
            the container/WireGuard networking that serves this UI. Only proceed if you have out-of-band
            (console) access to recover.
          </Alert>
        )}
        {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
        {isLoading && <Box sx={{ p: 2, textAlign: "center" }}><CircularProgress /></Box>}

        {!run && findings.length > 0 && (
          <Stack spacing={0.5} sx={{ mb: 2 }}>
            {findings.map((f) => (
              <FindingRow key={f.ruleId} f={f} checked={selected.has(f.ruleId)} onToggle={() => toggle(f.ruleId)} />
            ))}
          </Stack>
        )}
        {!run && !isLoading && findings.length === 0 && (
          <Typography variant="body2" color="text.secondary">No failed rules to remediate.</Typography>
        )}

        {anyImpacting && !run && (
          <FormControlLabel
            control={<Checkbox checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />}
            label="I understand the selected access-impacting rules may cut off Provenance's access to this host."
          />
        )}
        {controlPlane && !run && (
          <FormControlLabel
            control={<Checkbox checked={confirmCP} onChange={(e) => setConfirmCP(e.target.checked)} />}
            label="I understand this is a Provenance control-plane host and remediating it may lock Provenance out of the fleet."
          />
        )}

        {preview != null && (
          <Box sx={{ mt: 1 }}>
            <Typography variant="overline" color="text.secondary">Remediation script (preview)</Typography>
            <Box component="pre" sx={{ m: 0, p: 1.5, bgcolor: "action.hover", borderRadius: 1, fontSize: 12, overflow: "auto", maxHeight: 280 }}>
              {preview || "(oscap produced no fix for the selected rules)"}
            </Box>
          </Box>
        )}

        {run && (
          <Box>
            <Typography variant="subtitle2" sx={{ mb: 1 }}>
              Remediation {run.status}{run.exitCode != null ? ` (exit ${run.exitCode})` : ""}
              {run.status === "running" && <CircularProgress size={14} sx={{ ml: 1 }} />}
            </Typography>
            {run.error && <Alert severity="error" sx={{ mb: 1 }}>{run.error}</Alert>}
            {run.output && (
              <Box component="pre" sx={{ m: 0, p: 1.5, bgcolor: "action.hover", borderRadius: 1, fontSize: 12, overflow: "auto", maxHeight: 280 }}>
                {run.output}
              </Box>
            )}
            {run.status === "completed" && (
              <Typography variant="body2" sx={{ mt: 1 }} color="text.secondary">
                A verification re-scan was run — see the latest scan in the history for the new score.
              </Typography>
            )}
          </Box>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Close</Button>
        {!run && (
          <>
            <Button disabled={selectedIds.length === 0 || busy} onClick={doPreview}>Preview</Button>
            <Button
              variant="contained" color="warning"
              disabled={selectedIds.length === 0 || busy || (anyImpacting && !confirm) || (controlPlane && !confirmCP)}
              onClick={apply}
            >
              Apply {selectedIds.length > 0 ? `(${selectedIds.length})` : ""}
            </Button>
          </>
        )}
      </DialogActions>
    </Dialog>
  );
}

function FindingRow({ f, checked, onToggle }: { f: ScanFinding; checked: boolean; onToggle: () => void }) {
  const sevColor = f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "default";
  return (
    <Stack direction="row" alignItems="center" spacing={1}>
      <Checkbox size="small" checked={checked} onChange={onToggle} sx={{ p: 0.5 }} />
      {f.severity && <Chip size="small" label={f.severity} color={sevColor as "error" | "warning" | "default"} variant="outlined" />}
      {f.accessImpacting && <Tooltip title="May cut off Provenance's access (SSH/firewall/lockout)"><Chip size="small" color="warning" label="⚠ access" /></Tooltip>}
      <Box sx={{ minWidth: 0 }}>
        <Typography variant="body2" noWrap>{f.title}</Typography>
        <Typography variant="caption" color="text.secondary" noWrap sx={{ display: "block" }}>{f.ruleId}</Typography>
      </Box>
    </Stack>
  );
}

function ScanReportViewer({ scanId, token, onClose }: { scanId: string | null; token: string; onClose: () => void }) {
  // Fetch the HTML and render via srcdoc (sandboxed) rather than framing the URL,
  // so a reverse proxy's X-Frame-Options can't block the embed.
  const { data: html, isLoading, isError } = useQuery({
    queryKey: ["scan-report", scanId],
    queryFn: () => fetchScanReport(scanId as string, token),
    enabled: Boolean(scanId),
  });
  return (
    <Dialog open={Boolean(scanId)} onClose={onClose} fullWidth maxWidth="lg" PaperProps={{ sx: { height: "90vh" } }}>
      <DialogTitle sx={{ display: "flex", alignItems: "center", gap: 1 }}>
        <span style={{ flexGrow: 1 }}>Scan report</span>
        {scanId && <Button size="small" component="a" href={scanReportUrl(scanId, token, true)}>Download</Button>}
        <Button size="small" onClick={onClose}>Close</Button>
      </DialogTitle>
      <DialogContent sx={{ p: 0 }}>
        {isLoading && <Box sx={{ p: 4, textAlign: "center" }}><CircularProgress /></Box>}
        {isError && <Alert severity="error" sx={{ m: 2 }}>Could not load the report.</Alert>}
        {html && (
          <iframe
            title="OpenSCAP report"
            srcDoc={html}
            sandbox="allow-scripts"
            style={{ width: "100%", height: "100%", border: "none" }}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}

// AbUpdatesSection offers to register an enrolled host as an updatable A/B machine.
//
// Rollouts select from the machine table and join to hosts, so a host with no
// machine record cannot be reached by one — not even by a rollout that targets
// the whole fleet. For an ordinary server that is correct. For an A/B machine
// this deployment did not image — restored from a backup, imaged by an earlier
// server, or one whose record was removed — it is bookkeeping standing in for a
// technical limit that isn't there: the machine has ab-update, an A/B layout and
// a working certificate, and is simply not written down.
//
// So it is shown here rather than buried on the Imaging page, because "why can I
// not roll out to this host" is a question asked while looking at the host. It
// deliberately does not hide itself on hosts that turn out not to be A/B: it
// cannot know that without asking the machine, and a control that appears only
// once you no longer need it is not much of a control. Registering a non-A/B
// host refuses, and says so.
function AbUpdatesSection({ host }: { host: Host }) {
  const qc = useQueryClient();
  const canManage = useAuthStore((s) => s.has("Imaging.Manage"));
  const [error, setError] = useState<string | null>(null);

  // Read-only, and only for someone who could act on it. A viewer without
  // imaging access should not be shown a section they cannot use, and the query
  // would 403 anyway.
  const { data } = useQuery({
    queryKey: ["machines"],
    queryFn: listMachines,
    enabled: canManage,
  });
  const machine = data?.machines.find((m) => m.hostId === host.id);

  const register = useMutation({
    mutationFn: () => registerHostForUpdates(host.id),
    onSuccess: () => {
      setError(null);
      qc.invalidateQueries({ queryKey: ["machines"] });
    },
    onError: (e: any) => setError(e?.response?.data?.error ?? "Registration failed."),
  });

  if (!canManage) return null;

  return (
    <>
      <Typography variant="overline" color="text.secondary" sx={{ display: "block", mt: 2 }}>
        A/B updates
      </Typography>
      {machine ? (
        <DetailRows rows={[
          ["Registered", "yes — this host can receive RAUC bundles from a rollout"],
          ["Machine id", machine.id],
          ["Running slot", machine.slot || "unknown"],
          ["Version", machine.version || "unknown"],
        ]} />
      ) : (
        <Stack spacing={1} sx={{ mt: 0.5 }}>
          <Typography variant="body2" color="text.secondary">
            This host has no machine record, so rollouts cannot reach it — including
            one that targets every host. If it is an A/B machine that this server did
            not image, register it: its slot and version are read from the machine
            itself over SSH, not assumed.
          </Typography>
          {error && <Alert severity="warning" onClose={() => setError(null)}>{error}</Alert>}
          <Box>
            <Button
              size="small"
              variant="outlined"
              startIcon={<UpdateIcon />}
              disabled={register.isPending}
              onClick={() => register.mutate()}
            >
              {register.isPending ? "Reading the machine…" : "Register for updates"}
            </Button>
          </Box>
        </Stack>
      )}
    </>
  );
}

// HostKeySection shows the SSH host key(s) the gateway has pinned for a host and
// offers to re-trust it after a rebuild or replacement. The offline alert offers
// the same remedy, but only when the health check itself hit the mismatch — a
// host checked without SSH (a switch probed by TCP) stays "online" while every
// terminal session fails on the old pin, and had no way to clear it in the UI.
function HostKeySection({ host, offlineRemedyShown }: { host: Host; offlineRemedyShown: boolean }) {
  const has = useAuthStore((s) => s.has);
  const canClear = has("Host.Enroll");
  const qc = useQueryClient();
  const { data: pins, isError } = useQuery({
    queryKey: ["host-key-pins", host.id],
    queryFn: () => listHostKeyPins(host.id),
  });
  const [confirming, setConfirming] = useState(false);
  const clear = useMutation({
    mutationFn: () => clearHostKeyPins(host.id),
    onSuccess: () => {
      setConfirming(false);
      qc.invalidateQueries({ queryKey: ["host-key-pins", host.id] });
      qc.invalidateQueries({ queryKey: ["host", host.id] });
      qc.invalidateQueries({ queryKey: ["hosts"] });
    },
  });
  if (!pins && !isError) return null;
  return (
    <Box sx={{ mt: 2 }}>
      <Typography variant="overline" color="text.secondary">SSH host key</Typography>
      {isError ? (
        <Typography variant="body2" color="text.secondary">Could not read the pinned keys.</Typography>
      ) : pins!.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          No key pinned — the next connection pins the key the host presents.
        </Typography>
      ) : (
        <Stack spacing={0.25}>
          {pins!.map((p) => (
            <Typography key={`${p.host}-${p.keyType}`} variant="body2" sx={{ fontFamily: "monospace", wordBreak: "break-all" }}>
              {p.keyType} {p.fingerprint}{" "}
              <Typography component="span" variant="caption" color="text.secondary" sx={{ fontFamily: "inherit" }}>
                ({p.host} · {p.source === "pinned" ? "pre-seeded" : "first use"})
              </Typography>
            </Typography>
          ))}
        </Stack>
      )}
      {!offlineRemedyShown && canClear && Boolean(pins?.length) && !confirming && !clear.isSuccess && (
        <Button size="small" sx={{ mt: 0.5, px: 0 }} onClick={() => setConfirming(true)}>
          Trust new key…
        </Button>
      )}
      {confirming && (
        <Alert
          severity="warning"
          sx={{ mt: 1 }}
          action={
            <Stack direction="row" spacing={0.5}>
              <Button color="inherit" size="small" onClick={() => setConfirming(false)}>Cancel</Button>
              <Button color="inherit" size="small" disabled={clear.isPending} onClick={() => clear.mutate()}>
                {clear.isPending ? "Clearing…" : "Trust new key"}
              </Button>
            </Stack>
          }
        >
          <Typography variant="body2">
            Only if this host was rebuilt or replaced: the next connection pins whatever key it
            presents. Confirm it is really your host first
            (<code>ssh-keyscan {host.hostname} | ssh-keygen -lf -</code>).
          </Typography>
        </Alert>
      )}
      {clear.isSuccess && (
        <Typography variant="caption" color="success.main" sx={{ display: "block", mt: 0.5 }}>
          Cleared {clear.data} pin{clear.data === 1 ? "" : "s"} — the next connection pins the key the host presents now.
        </Typography>
      )}
      {clear.isError && (
        <Typography variant="caption" color="error.main" sx={{ display: "block", mt: 0.5 }}>
          Could not clear the pin: {(clear.error as Error).message}
        </Typography>
      )}
    </Box>
  );
}

// HostDetailsDialog shows collected facts about a host (distro, kernel, CPU,
// memory) plus live status. It fetches the single host on demand — so the list
// payload stays light at scale — and seeds from the row for an instant render,
// then refreshes to the latest monitor-collected values.
export function HostDetailsDialog({ host, onClose }: { host: Host | null; onClose: () => void }) {
  const { data } = useQuery({
    queryKey: ["host", host?.id],
    queryFn: () => getHost(host!.id),
    enabled: Boolean(host),
    initialData: host ?? undefined,
  });
  const h = data ?? host;
  const inv = h?.inventory;
  const st = h?.status;
  const met = h?.metrics;
  // RDP (Windows) hosts have no SSH/kernel/apt-updates and aren't on the WireGuard
  // overlay; their facts come from WinRM. Hide the fields that don't apply.
  const isRDP = h?.protocol === "rdp";

  // Container image findings, fetched once for the fleet and joined by digest.
  // The same image runs in many places and its findings are identical wherever
  // it runs, so this is one small table rather than a payload repeated per host.
  // Only fetched when this host actually has containers.
  const { data: imageScanList = [] } = useQuery({
    queryKey: ["container-images"],
    queryFn: listContainerImages,
    enabled: Boolean(host) && Boolean(inv?.containers?.length),
    staleTime: 5 * 60_000,
  });
  const imageScans = useMemo(() => {
    const m: Record<string, ContainerImageScan> = {};
    for (const sc of imageScanList) m[sc.digest] = sc;
    return m;
  }, [imageScanList]);

  const { data: software = [] } = useQuery({
    queryKey: ["host-software", host?.id],
    queryFn: () => listHostSoftware(host!.id),
    enabled: Boolean(host) && isRDP,
  });
  const refresh = useMutation({ mutationFn: () => refreshHostFacts(host!.id) });
  const qc = useQueryClient();
  const [maintAnchor, setMaintAnchor] = useState<null | HTMLElement>(null);
  const setMaint = useMutation({
    mutationFn: (minutes: number) => setHostMaintenance(host!.id, minutes),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["host", host?.id] }); qc.invalidateQueries({ queryKey: ["hosts"] }); },
  });
  const clearMaint = useMutation({
    mutationFn: () => clearHostMaintenance(host!.id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["host", host?.id] }); qc.invalidateQueries({ queryKey: ["hosts"] }); },
  });
  const inMaint = h ? maintenanceActive(h) : false;
  // A rebuilt host presents a new SSH host key, which the gateway refuses against
  // the pin it recorded on first contact. Clearing the pin is the documented
  // remedy, so offer it right where the error is shown.
  const keyMismatch = hostKeyMismatch(st?.lastError);
  const clearPins = useMutation({
    mutationFn: () => clearHostKeyPins(host!.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["host", host?.id] });
      qc.invalidateQueries({ queryKey: ["hosts"] });
    },
  });
  return (
    <Dialog open={Boolean(host)} onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>
        {h?.hostname ?? "Host"} · details
        {inMaint && (
          <Tooltip title={`Alerts silenced until ${fmtDate(h!.maintenanceUntil!)}`}>
            <Chip size="small" color="warning" label="In maintenance" sx={{ ml: 1 }} />
          </Tooltip>
        )}
      </DialogTitle>
      <DialogContent dividers>
        <Typography variant="overline" color="text.secondary">System</Typography>
        <DetailRows rows={[
          ["Operating system", inv?.osName],
          ["OS version", inv?.osVersion],
          ...(isRDP ? [] : [["Kernel", inv?.kernelVersion] as [string, string | undefined]]),
          ["Architecture", inv?.architecture],
          ["CPUs", inv?.cpuCount ? String(inv.cpuCount) : ""],
          ["Memory", fmtMem(inv?.memoryMb)],
          ...(isRDP ? [] : [
            ["SSH", inv?.sshVersion] as [string, string | undefined],
            ["Updates available", inv?.updatesAvailable != null
              ? `${inv.updatesAvailable}${inv.securityUpdates ? ` (${inv.securityUpdates} security)` : ""}`
              : ""] as [string, string | undefined],
            ["Reboot", rebootSummary(inv)] as [string, string | undefined],
          ]),
          ["Facts collected", inv?.collectedAt ? fmtDate(inv.collectedAt) : ""],
        ]} />
        {inv?.updatePackages && inv.updatePackages.length > 0 && (
          <Box sx={{ mt: 2 }}>
            <Typography variant="overline" color="text.secondary" sx={{ display: "block" }}>
              Pending updates ({inv.updatePackages.length})
            </Typography>
            <Box sx={{ maxHeight: 220, overflow: "auto", border: 1, borderColor: "divider", borderRadius: 1, p: 1 }}>
              <Stack spacing={0.25}>
                {[...inv.updatePackages]
                  .sort((a, b) => Number(b.security ?? false) - Number(a.security ?? false) || a.package.localeCompare(b.package))
                  .map((p) => (
                    <Stack key={p.package} direction="row" spacing={1} alignItems="center">
                      {p.security
                        ? <Chip size="small" color="error" label="security" sx={{ height: 18, "& .MuiChip-label": { px: 0.75, fontSize: 11 } }} />
                        : <Box sx={{ width: 64, flexShrink: 0 }} />}
                      <Typography variant="body2" sx={{ fontFamily: "monospace" }}>{p.package}</Typography>
                      {p.newVersion && <Typography variant="caption" color="text.secondary" noWrap>→ {p.newVersion}</Typography>}
                    </Stack>
                  ))}
              </Stack>
            </Box>
          </Box>
        )}
        <Typography variant="overline" color="text.secondary" sx={{ display: "block", mt: 2 }}>Status</Typography>
        <DetailRows rows={[
          ["State", st?.status],
          ["Uptime", fmtUptime(st?.uptimeSeconds)],
          ["Latency", st?.latencyMs != null ? `${st.latencyMs} ms` : ""],
          ...(isRDP ? [] : [[overlayLabel(host?.overlay), st ? (st.wgOk ? "healthy" : "—") : ""] as [string, string | undefined]]),
          ["Last checked", st?.checkedAt ? fmtDate(st.checkedAt) : ""],
        ]} />
        {/* Listening ports, next to the pending updates rather than on a page of
            their own: the question "is this CVE reachable" is asked while
            looking at the CVEs. */}
        {/* Containers. Shown even when the list is empty, because WHY it is empty
            is the interesting part: a host whose monitor account cannot reach the
            Docker socket answers nothing, and rendering that as "no containers"
            would report a clean host for the machines carrying the most
            software. */}
        {inv?.containersStatus && !(inv.containersStatus === "no_docker" && !inv.containersDetail) && (
          <Box sx={{ mt: 2 }}>
            <Typography variant="overline" color="text.secondary" sx={{ display: "block" }}>
              Containers{inv.containers?.length ? ` (${inv.containers.length})` : ""}
            </Typography>
            {inv.containersStatus === "no_access" && (
              <Alert severity="warning" sx={{ mb: 1 }}>
                A container runtime is installed, but this host's monitor account cannot
                reach it — so what is running here is unknown, and none of it is being
                scanned for vulnerabilities.
                {/* The probe's own words, because the two causes need opposite
                    actions and the group is not called "docker" everywhere. This
                    used to name that group from a guess. */}
                {inv.containersDetail && (
                  <Box component="div" sx={{ mt: 1, fontFamily: "monospace", fontSize: 12, wordBreak: "break-word" }}>
                    {inv.containersDetail}
                  </Box>
                )}
              </Alert>
            )}
            {inv.containersStatus === "no_docker" && inv.containersDetail && (
              <Alert severity="info" sx={{ mb: 1 }}>
                No container runtime is usable from this host's monitor account.
                <Box component="div" sx={{ mt: 1, fontFamily: "monospace", fontSize: 12, wordBreak: "break-word" }}>
                  {inv.containersDetail}
                </Box>
              </Alert>
            )}
            {inv.containersStatus === "unreachable" && (
              <Alert severity="info" sx={{ mb: 1 }}>
                The last sweep could not ask this host what it is running.
              </Alert>
            )}
            {inv.containersStatus === "ok" && !inv.containers?.length && (
              <Typography variant="body2" color="text.secondary">
                A container runtime is installed and nothing is running.
              </Typography>
            )}
            {!!inv.containers?.length && (
              <Box sx={{ maxHeight: 220, overflow: "auto", border: 1, borderColor: "divider", borderRadius: 1, p: 1 }}>
                <Stack spacing={0.25}>
                  {[...inv.containers]
                    .sort((a, b) => a.name.localeCompare(b.name))
                    .map((c) => (
                      <Stack key={c.id} direction="row" spacing={1} alignItems="center">
                        <Typography variant="body2" sx={{ fontFamily: "monospace", fontSize: 12, minWidth: 150 }}>
                          {c.name}
                        </Typography>
                        <Typography variant="caption" color="text.secondary" sx={{ flex: 1 }}>
                          {c.repository}{c.tag ? `:${c.tag}` : ""}
                        </Typography>
                        {/* The digest, abbreviated. A tag moves; this is what is
                            actually running, and it is what an update check and a
                            vulnerability scan both key on. */}
                        {c.digest && (
                          <Tooltip title={c.digest}>
                            <Typography variant="caption" color="text.secondary"
                                        sx={{ fontFamily: "monospace", fontSize: 11 }}>
                              {c.digest.replace("sha256:", "").slice(0, 12)}
                            </Typography>
                          </Tooltip>
                        )}
                        {/* What is wrong with this image, joined by digest.
                            "Not scanned yet" is shown as such rather than as a
                            zero: a blank where a count belongs reads as clean,
                            and on a container host that is the reassuring answer
                            to a question nobody has asked yet. */}
                        {(() => {
                          const sc = c.digest ? imageScans[c.digest] : undefined;
                          if (!sc) return null;
                          if (sc.pending) {
                            return <Chip label="not scanned" size="small" variant="outlined" />;
                          }
                          if (sc.error) {
                            return (
                              <Tooltip title={sc.error}>
                                <Chip label="scan failed" size="small" color="warning" variant="outlined" />
                              </Tooltip>
                            );
                          }
                          const crit = sc.critical ?? 0;
                          const high = sc.high ?? 0;
                          if (crit + high === 0) {
                            return <Chip label="no critical/high" size="small" color="success" variant="outlined" />;
                          }
                          return (
                            <Chip
                              label={`${crit ? `${crit} critical` : ""}${crit && high ? ", " : ""}${high ? `${high} high` : ""}`}
                              size="small" color={crit > 0 ? "error" : "warning"}
                            />
                          );
                        })()}
                        {c.state && c.state !== "running" && (
                          <Chip label={c.state} size="small" color="warning" variant="outlined" />
                        )}
                      </Stack>
                    ))}
                </Stack>
              </Box>
            )}
          </Box>
        )}

        {inv?.listeningPorts && inv.listeningPorts.length > 0 && (
          <Box sx={{ mt: 2 }}>
            <Typography variant="overline" color="text.secondary" sx={{ display: "block" }}>
              Listening ports ({inv.listeningPorts.length}
              {inv.listeningPorts.filter((p) => p.exposed).length > 0
                && `, ${inv.listeningPorts.filter((p) => p.exposed).length} exposed`})
            </Typography>
            <Box sx={{ maxHeight: 220, overflow: "auto", border: 1, borderColor: "divider", borderRadius: 1, p: 1 }}>
              <Stack spacing={0.25}>
                {[...inv.listeningPorts]
                  // Exposed first: a socket on loopback is a fact, a socket on a
                  // wildcard is a decision somebody should be able to see at a glance.
                  .sort((a, b) => Number(b.exposed) - Number(a.exposed) || a.port - b.port)
                  .map((p) => (
                    <Stack key={`${p.proto}-${p.address}-${p.port}`} direction="row" spacing={1} alignItems="center">
                      {p.exposed
                        ? <Chip size="small" color="warning" label="exposed"
                                sx={{ height: 18, "& .MuiChip-label": { px: 0.75, fontSize: 11 } }} />
                        : <Chip size="small" variant="outlined" label="local"
                                sx={{ height: 18, "& .MuiChip-label": { px: 0.75, fontSize: 11 } }} />}
                      <Typography variant="body2" sx={{ fontFamily: "monospace" }}>
                        {p.proto}/{p.port}
                      </Typography>
                      <Typography variant="caption" color="text.secondary" noWrap>
                        {p.address}{p.process ? ` · ${p.process}` : ""}
                      </Typography>
                    </Stack>
                  ))}
              </Stack>
            </Box>
            <Typography variant="caption" color="text.secondary">
              “Exposed” means bound to something other than loopback — reachable by
              whatever can route to that address.
            </Typography>
          </Box>
        )}
        {h && <HostNetworkExposure hostId={h.id} />}
        {/* A/B machines take updates as RAUC bundles through a rollout, which can
            only see hosts that have a machine record. RDP hosts never do. */}
        {!isRDP && h && <AbUpdatesSection host={h} />}
        {/* The re-trust remedy must not depend on the health check: a host whose
            check does not use SSH (network gear probed another way) stays
            "online" while every terminal session is refused on the old pin. */}
        {!isRDP && h && (
          <HostKeySection host={h} offlineRemedyShown={keyMismatch && Boolean(st?.lastError) && st?.status !== "online"} />
        )}
        {/* Why a host is offline was recorded all along but never shown, so the UI
            said "offline" and nothing else. A host-key mismatch — what a rebuilt
            host looks like — additionally gets its one-click remedy here. */}
        {st?.lastError && st.status !== "online" && (
          <Alert
            severity={keyMismatch ? "warning" : "error"}
            sx={{ mt: 1 }}
            action={keyMismatch ? (
              <Button
                color="inherit" size="small"
                disabled={clearPins.isPending}
                onClick={() => clearPins.mutate()}
              >
                {clearPins.isPending ? "Clearing…" : "Trust new key"}
              </Button>
            ) : undefined}
          >
            <Typography variant="body2" sx={{ wordBreak: "break-word" }}>{st.lastError}</Typography>
            {keyMismatch && (
              <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 0.5 }}>
                Expected after a legitimate rebuild. Clearing the pin re-trusts whatever key the
                host presents on the next connection — confirm it's really your host first
                (<code>ssh-keyscan {h?.hostname} | ssh-keygen -lf -</code>).
              </Typography>
            )}
            {clearPins.isSuccess && (
              <Typography variant="caption" color="success.main" sx={{ display: "block", mt: 0.5 }}>
                Cleared {clearPins.data} pin{clearPins.data === 1 ? "" : "s"} — the next check re-pins the host.
              </Typography>
            )}
            {clearPins.isError && (
              <Typography variant="caption" color="error.main" sx={{ display: "block", mt: 0.5 }}>
                Could not clear the pin: {(clearPins.error as Error).message}
              </Typography>
            )}
          </Alert>
        )}
        {met && (
          <>
            <Typography variant="overline" color="text.secondary" sx={{ display: "block", mt: 2 }}>Resources</Typography>
            <DetailRows rows={[
              ["Memory", met.memTotalMb ? `${met.memUsedPct != null ? Math.round(met.memUsedPct) + "% used · " : ""}${fmtMem(met.memTotalMb)} total` : ""],
              ["Load 1/5/15m", met.load1 != null ? `${met.load1} / ${met.load5 ?? "—"} / ${met.load15 ?? "—"}${met.loadPerCore != null ? `  (${met.loadPerCore.toFixed(2)}/core)` : ""}` : ""],
              ["Primary IP", met.primaryIp],
              ["Gateway", met.network?.defaultGateway],
            ]} />
            {met.disk && met.disk.length > 0 && (
              <Stack spacing={0.5} sx={{ mt: 0.5 }}>
                {met.disk.map((d) => (
                  <Stack key={d.mount} direction="row" spacing={2}>
                    <Typography variant="body2" color="text.secondary" sx={{ width: 150, flexShrink: 0 }}>{d.mount}</Typography>
                    <Typography variant="body2" sx={{ fontFamily: "monospace" }}>
                      {fmtBytes(d.usedBytes)} / {fmtBytes(d.sizeBytes)} ({Math.round(d.usePct)}% used)
                    </Typography>
                  </Stack>
                ))}
              </Stack>
            )}
          </>
        )}
        {isRDP && software.length > 0 && (
          <>
            <Typography variant="overline" color="text.secondary" sx={{ display: "block", mt: 2 }}>
              Installed software ({software.length})
            </Typography>
            <Box sx={{ maxHeight: 220, overflow: "auto", mt: 0.5 }}>
              {software.map((s, i) => (
                <Stack key={`${s.name}-${s.version}-${i}`} direction="row" spacing={2} sx={{ py: 0.25 }}>
                  <Typography variant="body2" sx={{ flexGrow: 1 }} noWrap title={s.name}>{s.name}</Typography>
                  <Typography variant="body2" color="text.secondary" sx={{ fontFamily: "monospace", flexShrink: 0 }}>
                    {s.version || "—"}
                  </Typography>
                </Stack>
              ))}
            </Box>
          </>
        )}
        {!inv && (
          <Typography variant="body2" color="text.secondary" sx={{ mt: 2 }}>
            No facts collected yet — they're gathered at enrollment and refreshed periodically by the monitor.
          </Typography>
        )}
        {/* Topology is asserted, not collected: a hypervisor or a NAS is not
            something a host can report about itself. Shown last because it is
            the one section here an operator WRITES. */}
        {h && (
          <>
            <Divider sx={{ my: 2 }} />
            <Typography variant="subtitle1" sx={{ mb: 1 }}>Dependencies</Typography>
            <HostDependencies hostId={h.id} />
          </>
        )}
      </DialogContent>
      <DialogActions>
        <Tooltip title="Re-collect pending updates and inventory on the next monitor check (instead of waiting for the hourly refresh)">
          <Button
            onClick={() => refresh.mutate()}
            disabled={refresh.isPending || refresh.isSuccess}
          >
            {refresh.isSuccess ? "Refresh queued" : refresh.isPending ? "Queuing…" : "Refresh facts"}
          </Button>
        </Tooltip>
        {inMaint ? (
          <Button color="warning" onClick={() => clearMaint.mutate()} disabled={clearMaint.isPending}>
            End maintenance
          </Button>
        ) : (
          <Tooltip title="Silence offline / updates-pending / scan-failure alerts for this host while you patch or reboot it">
            <Button onClick={(e) => setMaintAnchor(e.currentTarget)} disabled={setMaint.isPending}>
              Silence alerts
            </Button>
          </Tooltip>
        )}
        <Menu anchorEl={maintAnchor} open={Boolean(maintAnchor)} onClose={() => setMaintAnchor(null)}>
          {[["1 hour", 60], ["4 hours", 240], ["8 hours", 480], ["24 hours", 1440]].map(([label, mins]) => (
            <MenuItem
              key={label as string}
              onClick={() => { setMaint.mutate(mins as number); setMaintAnchor(null); }}
            >
              {label}
            </MenuItem>
          ))}
        </Menu>
        <Button onClick={onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  );
}

function DetailRows({ rows }: { rows: [string, string | undefined][] }) {
  return (
    <Stack spacing={0.5} sx={{ mt: 0.5 }}>
      {rows.map(([label, value]) => (
        <Stack key={label} direction="row" spacing={2}>
          <Typography variant="body2" color="text.secondary" sx={{ width: 150, flexShrink: 0 }}>{label}</Typography>
          <Typography variant="body2" sx={{ fontFamily: "monospace", wordBreak: "break-word" }}>{value || "—"}</Typography>
        </Stack>
      ))}
    </Stack>
  );
}

function fmtBytes(b: number): string {
  if (!b) return "0";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let v = b, i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
}

function fmtMem(mb?: number): string {
  if (!mb) return "";
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb} MB`;
}

function fmtUptime(secs?: number): string {
  if (!secs || secs <= 0) return "";
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

// HostAccessDialog manages who can reach a host: the groups it belongs to and
// individual users granted direct access. Access to a host is the union of
// these (plus any active just-in-time grants).
function HostAccessDialog({ host, onClose }: { host: Host | null; onClose: () => void }) {
  const qc = useQueryClient();
  const hostId = host?.id ?? "";
  const [userToAdd, setUserToAdd] = useState("");
  const [groupToAdd, setGroupToAdd] = useState("");

  const { data: access } = useQuery({
    queryKey: ["host-access", hostId],
    queryFn: () => getHostAccess(hostId),
    enabled: Boolean(host),
  });
  const { data: allGroups } = useQuery({ queryKey: ["groups"], queryFn: listGroups, enabled: Boolean(host) });
  const { data: allUsers } = useQuery({ queryKey: ["users"], queryFn: listUsers, enabled: Boolean(host) });

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["host-access", hostId] });
    void qc.invalidateQueries({ queryKey: ["hosts"] });
  };
  const mut = (fn: () => Promise<void>) => async () => { await fn(); refresh(); };

  const addUserMut = useMutation({ mutationFn: (uid: string) => addHostUser(hostId, uid), onSuccess: () => { setUserToAdd(""); refresh(); } });
  const rmUserMut = useMutation({ mutationFn: (uid: string) => removeHostUser(hostId, uid), onSuccess: refresh });
  const addGroupMut = useMutation({ mutationFn: (gid: string) => addHostGroup(hostId, gid), onSuccess: () => { setGroupToAdd(""); refresh(); } });
  const rmGroupMut = useMutation({ mutationFn: (gname: string) => {
    const g = (allGroups ?? []).find((x) => x.name === gname);
    return g ? removeHostGroup(hostId, g.id) : Promise.resolve();
  }, onSuccess: refresh });

  const grantedGroupNames = new Set(access?.groups ?? []);
  const grantedUserIds = new Set((access?.users ?? []).map((u) => u.id));
  const availableGroups = (allGroups ?? []).filter((g) => !grantedGroupNames.has(g.name));
  const availableUsers = (allUsers ?? []).filter((u) => !grantedUserIds.has(u.id));

  return (
    <Dialog open={Boolean(host)} onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>Access — {host?.hostname}</DialogTitle>
      <DialogContent dividers>
        <Typography variant="subtitle2" gutterBottom>Groups</Typography>
        <Stack direction="row" spacing={1} sx={{ flexWrap: "wrap", mb: 1 }}>
          {(access?.groups ?? []).length === 0 && (
            <Typography variant="body2" color="text.secondary">No groups assigned.</Typography>
          )}
          {(access?.groups ?? []).map((g) => (
            <Chip key={g} label={g} onDelete={mut(() => rmGroupMut.mutateAsync(g))} />
          ))}
        </Stack>
        <Stack direction="row" spacing={1} sx={{ mb: 2 }}>
          <TextField
            select size="small" label="Add group" value={groupToAdd}
            onChange={(e) => setGroupToAdd(e.target.value)} sx={{ minWidth: 220 }}
          >
            {availableGroups.length === 0 && <MenuItem value="" disabled>No more groups</MenuItem>}
            {availableGroups.map((g) => <MenuItem key={g.id} value={g.id}>{g.name}</MenuItem>)}
          </TextField>
          <Button variant="outlined" disabled={!groupToAdd || addGroupMut.isPending} onClick={() => addGroupMut.mutate(groupToAdd)}>Add</Button>
        </Stack>

        <Divider sx={{ my: 1 }} />

        <Typography variant="subtitle2" gutterBottom>Individual users (direct access)</Typography>
        <List dense>
          {(access?.users ?? []).length === 0 && (
            <Typography variant="body2" color="text.secondary">No users granted direct access.</Typography>
          )}
          {(access?.users ?? []).map((u) => (
            <ListItem key={u.id} disableGutters>
              <ListItemText primary={u.username} secondary={u.displayName || u.email} />
              <ListItemSecondaryAction>
                <IconButton edge="end" size="small" color="error" disabled={rmUserMut.isPending} onClick={() => rmUserMut.mutate(u.id)}>
                  <DeleteIcon fontSize="small" />
                </IconButton>
              </ListItemSecondaryAction>
            </ListItem>
          ))}
        </List>
        <Stack direction="row" spacing={1} sx={{ mt: 1 }}>
          <TextField
            select size="small" label="Add user" value={userToAdd}
            onChange={(e) => setUserToAdd(e.target.value)} sx={{ minWidth: 220 }}
          >
            {availableUsers.length === 0 && <MenuItem value="" disabled>No more users</MenuItem>}
            {availableUsers.map((u) => <MenuItem key={u.id} value={u.id}>{u.username}</MenuItem>)}
          </TextField>
          <Button variant="outlined" disabled={!userToAdd || addUserMut.isPending} onClick={() => addUserMut.mutate(userToAdd)}>Add</Button>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  );
}

// EnrollCredsDialog collects how to reach the host for the initial bootstrap:
// an SSH password (installs CA trust + WireGuard on a brand-new host), or the
// session certificate when the host already trusts the Provenance CA.
export function EnrollCredsDialog({
  host, onClose, onSubmit, onPipeFinish,
}: {
  host: Host | null;
  onClose: () => void;
  // Both carry the RESOLVED overlay alongside their payload, for display only. The
  // request itself still sends "" for "deployment default" so the backend stays the
  // one that decides — but the progress dialog has to name the transport, and only
  // this component knows what the default resolves to.
  onSubmit: (params: EnrollParams, resolvedOverlay: string) => void;
  onPipeFinish: (hostPublicKey: string, resolvedOverlay: string) => void;
}) {
  const [method, setMethod] = useState<"password" | "key" | "agent" | "pipe" | "trusted">("password");
  const [bootstrapUser, setBootstrapUser] = useState("root");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [sudoPassword, setSudoPassword] = useState("");
  const [wgEndpoint, setWgEndpoint] = useState("");
  const [viaJump, setViaJump] = useState(false);
  const [skipWireGuard, setSkipWireGuard] = useState(false);
  // VPN overlay: "" = deployment default. openvpn is the FIPS overlay.
  const [overlay, setOverlay] = useState<"" | "wireguard" | "openvpn">("");
  // Post-quantum policy: "" keeps whatever the host has (a new host follows Provenance).
  const [pqcPolicy, setPqcPolicy] = useState<"" | "default" | "off" | "prefer" | "require">("");
  // No-install (ssh-pipe) flow state.
  const [sshTarget, setSshTarget] = useState("");
  const [hostPubKey, setHostPubKey] = useState("");
  const token = useAuthStore((s) => s.accessToken);
  // Pre-fill the jump host's VPN endpoint with the configured default; the same call
  // reports which overlay "Deployment default" resolves to on this install.
  const { data: nextWG } = useQuery({ queryKey: ["next-wg"], queryFn: nextWGAddress, enabled: Boolean(host) });
  useEffect(() => {
    if (nextWG?.jumpEndpoint && wgEndpoint === "") setWgEndpoint(nextWG.jumpEndpoint);
  }, [nextWG?.jumpEndpoint, wgEndpoint]);

  // What the backend will actually resolve the overlay to — same precedence it uses:
  // this dialog's choice, then the host's recorded overlay, then the deployment
  // default. The dialog has to agree with it, because a certificate overlay
  // authenticates the host with a client cert issued when the script is generated:
  // the no-install flow then prints no public key and has none to hand back. Reading
  // only the dropdown would leave "Deployment default" on an OpenVPN install
  // demanding a key that is never printed, with no way to finish.
  const effectiveOverlay = overlay || host?.overlay || nextWG?.overlay || "wireguard";
  const certOverlay = effectiveOverlay === "openvpn";
  // The address plan this enrollment will draw from, and whether it moves the host
  // off the transport it is on. Each overlay has its own subnet, so a switch always
  // renumbers the host — worth saying before the operator clicks Enroll rather than
  // leaving them to discover the address changed.
  const targetPlan = nextWG?.overlays?.find((p) => p.name === effectiveOverlay);
  const switching =
    Boolean(host?.enrolled) && Boolean(host?.overlay) && host?.overlay !== effectiveOverlay;
  // Keep the endpoint's port in step with the selected overlay. The two transports
  // listen on different ports, and OpenVPN IGNORES whatever port is typed here — it
  // always dials the deployment's OpenVPN port — so leaving WireGuard's 51820 on
  // screen for an OpenVPN enrollment invites an operator to "fix" a value that was
  // never used. Only fires when the overlay actually changes, so a port typed by hand
  // survives everything except picking a different transport.
  const portedFor = useRef<string>("");
  useEffect(() => {
    if (!targetPlan || skipWireGuard) return;
    if (portedFor.current === targetPlan.name) return;
    portedFor.current = targetPlan.name;
    setWgEndpoint((cur) => {
      const base = cur || nextWG?.jumpEndpoint || "";
      const hostPart = base.replace(/:\d+$/, "");
      return hostPart ? `${hostPart}:${targetPlan.port}` : base;
    });
  }, [targetPlan, skipWireGuard, nextWG?.jumpEndpoint]);

  // The script is generated per (endpoint, overlay): both have to ride the URL, since
  // the operator fetches it themselves and there is no other channel to the backend.
  const scriptParams = new URLSearchParams();
  if (wgEndpoint) scriptParams.set("wgEndpoint", wgEndpoint);
  if (overlay) scriptParams.set("overlay", overlay);
  const scriptQuery = scriptParams.toString();
  const scriptUrl =
    `${window.location.origin}/api/v1/hosts/${host?.id ?? "<host-id>"}/enroll/script` +
    (scriptQuery ? `?${scriptQuery}` : "");
  // Land the script on the host first, then run it over a SECOND ssh with a TTY
  // (-t). Piping straight into `ssh host sudo sh` gives sudo the script on stdin
  // and no terminal, so any host whose sudo asks for a password dies with
  // "sudo: a terminal is required to read the password". The split costs one
  // extra connection and works whether or not sudo prompts. The script is
  // written to the login user's home, not /tmp — no symlink race on a shared host.
  const pipeCommand =
    `curl -fsSL -H "Authorization: Bearer ${token ?? "<YOUR_TOKEN>"}" \\\n` +
    `  "${scriptUrl}" \\\n` +
    `  | ssh ${sshTarget || "<user@host>"} 'cat > ~/prov-enroll.sh' \\\n` +
    `  && ssh -t ${sshTarget || "<user@host>"} 'sudo sh ~/prov-enroll.sh; rm -f ~/prov-enroll.sh'`;
  // SSH-agent bridge command, filled in so it's copy-paste runnable. The bridge
  // authenticates the WebSocket with the live *session* token — a flt_
  // service-account token can't open that socket (it isn't a JWT).
  const agentCommand =
    `prov-enroll-agent \\\n` +
    `  -url ${window.location.origin} \\\n` +
    `  -host ${host?.id ?? "<host-id>"} \\\n` +
    `  -token ${token ?? "<YOUR_TOKEN>"} \\\n` +
    `  -bootstrap-user ${bootstrapUser || "<ssh-user>"}` +
    (viaJump ? ` \\\n  -via-jump` : "");

  // Download the enrollment script (bash for SSH hosts, PowerShell for Windows).
  const downloadScript = async (ext: string) => {
    const res = await fetch(scriptUrl, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
    const text = await res.text();
    saveBlob(new Blob([text], { type: "text/plain" }),
      `prov-enroll-${host?.hostname ?? "host"}.${ext}`);
  };

  // Windows/RDP hosts join the overlay via a PowerShell WireGuard script (dial-out),
  // then the operator pastes the reported public key back — no SSH/CA trust.
  if (host?.protocol === "rdp") {
    return (
      <Dialog open={Boolean(host)} onClose={onClose} fullWidth maxWidth="sm">
        <DialogTitle>Enroll {host.hostname} (Windows / WireGuard)</DialogTitle>
        <DialogContent>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1, mb: 2 }}>
            Joins this Windows host to the WireGuard overlay by dialing out to the jump host,
            so its RDP session and fact collection are reachable from anywhere — no inbound
            firewall rules. Run the script once, elevated, on the host.
          </Typography>
          <Stack spacing={2}>
            <TextField
              label="Jump host WireGuard endpoint" value={wgEndpoint}
              onChange={(e) => setWgEndpoint(e.target.value)}
              helperText="host:port the Windows client dials (publicly reachable)"
            />
            <Box>
              <Button variant="outlined" onClick={() => void downloadScript("ps1")}>
                Download PowerShell script (.ps1)
              </Button>
              <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 1 }}>
                On {host.hostname}: open an <b>elevated PowerShell</b> and run the downloaded
                <code> prov-enroll-{host.hostname}.ps1</code> (you may need
                <code> Set-ExecutionPolicy -Scope Process Bypass</code> first). It installs
                WireGuard, brings up the tunnel, and prints a public key.
              </Typography>
            </Box>
            <TextField
              label="WireGuard public key (from the script output)" value={hostPubKey}
              onChange={(e) => setHostPubKey(e.target.value)} fullWidth
              helperText="Paste the key the script printed, then finish."
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose}>Close</Button>
          <Button variant="contained" disabled={hostPubKey.trim() === ""}
            onClick={() => onPipeFinish(hostPubKey.trim(), "wireguard")}>
            Finish enrollment
          </Button>
        </DialogActions>
      </Dialog>
    );
  }

  return (
    <Dialog open={Boolean(host)} onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>Enroll {host?.hostname}</DialogTitle>
      <DialogContent>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 1, mb: 2 }}>
          Enrollment installs the SSH CA trust and WireGuard on the host, joins it to the
          VPN overlay, and verifies per-user certificate login through the jump host.
        </Typography>
        <FormControl sx={{ mb: 2 }}>
          <FormLabel>How should we reach this host first?</FormLabel>
          <RadioGroup value={method} onChange={(e) => setMethod(e.target.value as "password" | "key" | "agent" | "trusted")}>
            <FormControlLabel
              value="password" control={<Radio />}
              label="SSH password — install everything (new/existing host with no setup)"
            />
            <FormControlLabel
              value="key" control={<Radio />}
              label="SSH private key — for hosts with password auth disabled (uses a key already in authorized_keys)"
            />
            <FormControlLabel
              value="agent" control={<Radio />}
              label="SSH agent — run a small bridge from your laptop; the key never leaves your machine"
            />
            <FormControlLabel
              value="pipe" control={<Radio />}
              label="No install — pipe a script through your own ssh (nothing to install, key stays local)"
            />
            <FormControlLabel
              value="trusted" control={<Radio />}
              label="Host already trusts the Provenance CA (re-provision only)"
            />
          </RadioGroup>
        </FormControl>
        {method === "password" && (
          <Stack spacing={2}>
            <TextField
              label="SSH user" value={bootstrapUser}
              onChange={(e) => setBootstrapUser(e.target.value)}
              helperText="A user with sudo, or root"
            />
            <TextField
              label="SSH password" type="password" value={password}
              onChange={(e) => setPassword(e.target.value)} autoFocus
              helperText="Used once to bootstrap trust; never stored"
            />
            <TextField
              label="Sudo password (optional)" type="password" value={sudoPassword}
              onChange={(e) => setSudoPassword(e.target.value)}
              helperText="Only if this user's sudo requires a password different from the SSH password"
            />
          </Stack>
        )}
        {method === "agent" && (
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField
              label="SSH user on the host" value={bootstrapUser}
              onChange={(e) => setBootstrapUser(e.target.value)}
              size="small"
              helperText="The account your loaded key authenticates as; needs sudo (or root)"
            />
            <Alert severity="info">
              The browser can't reach your SSH agent, so run the bridge from your
              laptop — your key never leaves your machine (only signatures are
              forwarded). With your key loaded (<code>ssh-add</code>), run:
              <Box sx={{ position: "relative" }}>
                <Box
                  component="pre"
                  sx={{ mt: 1, p: 1, pr: 5, bgcolor: "action.hover", borderRadius: 1, fontSize: 12, whiteSpace: "pre-wrap", wordBreak: "break-all" }}
                >
                  {agentCommand}
                </Box>
                <Tooltip title="Copy command">
                  <IconButton
                    size="small" sx={{ position: "absolute", top: 12, right: 4 }}
                    onClick={() => navigator.clipboard?.writeText(agentCommand)}
                  >
                    <ContentCopyIcon fontSize="small" />
                  </IconButton>
                </Tooltip>
              </Box>
              The command carries your current session token, which is short-lived —
              run it promptly, or copy it again after re-login. Build the bridge with{" "}
              <code>make enroll-agent</code>.
            </Alert>
          </Stack>
        )}
        {method === "pipe" && (
          <Stack spacing={2} sx={{ mt: 1 }}>
            <Typography variant="body2" color="text.secondary">
              Nothing to install. <b>Step 1:</b> run this in your terminal — it
              fetches a bootstrap script and sends it over <i>your own</i> ssh,
              then runs it on a second connection with a terminal so sudo can
              prompt for your password. Your key never leaves your machine.
              The script is built for the <b>VPN overlay</b> selected below, so
              pick that first — the command changes with it.
            </Typography>
            <TextField
              label="Your SSH target (user@host)" value={sshTarget}
              onChange={(e) => setSshTarget(e.target.value)}
              placeholder="opsadmin@web-01" size="small"
              helperText="The host login you already use; needs sudo on the host"
            />
            <Box sx={{ position: "relative" }}>
              <Box
                component="pre"
                sx={{ p: 1.5, pr: 5, bgcolor: "action.hover", borderRadius: 1, fontSize: 12, whiteSpace: "pre-wrap", wordBreak: "break-all", m: 0 }}
              >
                {pipeCommand}
              </Box>
              <Tooltip title="Copy command">
                <IconButton
                  size="small" sx={{ position: "absolute", top: 4, right: 4 }}
                  onClick={() => navigator.clipboard?.writeText(pipeCommand)}
                >
                  <ContentCopyIcon fontSize="small" />
                </IconButton>
              </Tooltip>
            </Box>
            {certOverlay ? (
              <>
                <Alert severity="info">
                  The script carries this host's OpenVPN client certificate and key —
                  it is a credential. The command above deletes it from the host after
                  the run; don't leave copies elsewhere.
                </Alert>
                <Typography variant="body2" color="text.secondary">
                  <b>Step 2:</b> nothing to paste back — the tunnel authenticates with
                  the certificate Provenance issued, and the jump host was configured when
                  you fetched the script. Once it has run, finish here and Provenance
                  verifies certificate login over the new tunnel.
                </Typography>
              </>
            ) : (
              <>
                <Typography variant="body2" color="text.secondary">
                  <b>Step 2:</b> the script prints a <b>host public key</b> at the end.
                  Paste it here and finish — Provenance adds the jump-host peer and verifies
                  certificate login.
                </Typography>
                <TextField
                  label="Host public key" value={hostPubKey}
                  onChange={(e) => setHostPubKey(e.target.value)}
                  fullWidth size="small"
                  placeholder="base64 key printed by the script"
                  inputProps={{ style: { fontFamily: "monospace", fontSize: 12 } }}
                />
              </>
            )}
          </Stack>
        )}
        {method === "key" && (
          <Stack spacing={2}>
            <TextField
              label="SSH user" value={bootstrapUser}
              onChange={(e) => setBootstrapUser(e.target.value)}
              helperText="The user whose key is in the host's authorized_keys (e.g. root or a sudo user)"
            />
            <TextField
              label="Private key (PEM)" value={privateKey}
              onChange={(e) => setPrivateKey(e.target.value)} autoFocus
              multiline minRows={4} fullWidth
              placeholder={"-----BEGIN OPENSSH PRIVATE KEY-----\n…\n-----END OPENSSH PRIVATE KEY-----"}
              helperText="An existing key already trusted on the host. Used once over HTTPS for bootstrap; never stored."
              inputProps={{ style: { fontFamily: "monospace", fontSize: 12 } }}
            />
            <TextField
              label="Key passphrase (optional)" type="password" value={keyPassphrase}
              onChange={(e) => setKeyPassphrase(e.target.value)}
              helperText="Only if the private key is encrypted"
            />
            <TextField
              label="Sudo password (optional)" type="password" value={sudoPassword}
              onChange={(e) => setSudoPassword(e.target.value)}
              helperText="Only if this user's sudo requires a password (leave blank for root or passwordless sudo)"
            />
          </Stack>
        )}
        <FormControlLabel
          sx={{ mt: 2, display: "block" }}
          control={<Checkbox checked={skipWireGuard} onChange={(e) => setSkipWireGuard(e.target.checked)} />}
          label="Directly reachable from the jump host — skip WireGuard"
        />
        {skipWireGuard && (
          <Typography variant="caption" color="text.secondary" sx={{ display: "block", ml: 4, mb: 1 }}>
            For hosts on the jump host's LAN (or the host running Provenance itself). No overlay is set up;
            the host is reached at its management address through the jump host.
          </Typography>
        )}
        <TextField
          select fullWidth sx={{ mt: 2 }}
          label="VPN overlay" value={overlay}
          onChange={(e) => setOverlay(e.target.value as "" | "wireguard" | "openvpn")}
          disabled={skipWireGuard}
          helperText="Transport the host uses to reach the jump host. OpenVPN is the FIPS-approved (certificate-authenticated) overlay; WireGuard is the default. Switching an enrolled host between them is just a re-enrollment — Provenance renumbers it and retires the transport it leaves."
        >
          <MenuItem value="">
            Deployment default ({host?.overlay || nextWG?.overlay || "wireguard"})
          </MenuItem>
          <MenuItem value="wireguard">WireGuard</MenuItem>
          <MenuItem value="openvpn">OpenVPN (FIPS)</MenuItem>
        </TextField>
        <TextField
          select fullWidth sx={{ mt: 2 }}
          label="Post-quantum policy" value={pqcPolicy}
          onChange={(e) => setPqcPolicy(e.target.value as "" | "default" | "off" | "prefer" | "require")}
          helperText="Hybrid ML-KEM key exchange for this host's sshd and its overlay tunnel (a WireGuard pre-shared key, or hybrid OpenVPN groups). Require makes the host's sshd refuse classical key exchange and needs OpenSSH 9.9 or newer (Debian 13 ships 10.0). Applied as the last enrollment step, through a verified change that undoes itself if it cuts the host off."
        >
          <MenuItem value="">Keep the host's current policy (a new host follows Provenance's mode)</MenuItem>
          <MenuItem value="default">Follow Provenance's mode</MenuItem>
          <MenuItem value="off">Off</MenuItem>
          <MenuItem value="prefer">Prefer post-quantum</MenuItem>
          <MenuItem value="require">Require post-quantum</MenuItem>
        </TextField>
        {!skipWireGuard && targetPlan && (
          <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 0.5, ml: 1.5 }}>
            {switching ? (
              <>
                Moves this host from <b>{overlayLabel(host?.overlay)}</b> to <b>{overlayLabel(effectiveOverlay)}</b>.
                Each overlay numbers hosts from its own subnet, so it is renumbered from{" "}
                <code>{host?.wgAddress}</code> into <code>{targetPlan.subnet}</code>
                {nextWG?.nextAddress?.[effectiveOverlay] && <> (next free: <code>{nextWG.nextAddress[effectiveOverlay]}</code>)</>}.
                The old transport is retired once the new tunnel is proven.
              </>
            ) : (
              <>
                Address comes from <code>{targetPlan.subnet}</code>
                {!host?.wgAddress && nextWG?.nextAddress?.[effectiveOverlay] && <> (next free: <code>{nextWG.nextAddress[effectiveOverlay]}</code>)</>}.
                Hosts dial the jump host on <code>{targetPlan.port}/{targetPlan.protocol}</code> — it must be open on the firewall.
              </>
            )}
          </Typography>
        )}
        <TextField
          fullWidth sx={{ mt: 2 }}
          label="Jump host VPN endpoint" value={wgEndpoint}
          onChange={(e) => setWgEndpoint(e.target.value)}
          disabled={skipWireGuard}
          helperText={
            targetPlan
              ? `Public address the HOST uses to reach the VPN server. ${overlayLabel(effectiveOverlay)} always dials ${targetPlan.port}/${targetPlan.protocol}, whatever port is written here. Must be resolvable from the host — not an internal Docker name.`
              : "Public address:port the HOST uses to reach the VPN server (e.g. vpn.example.com:51820). Must be resolvable from the host — not an internal Docker name."
          }
        />
        <FormControlLabel
          sx={{ mt: 1 }}
          control={<Checkbox checked={viaJump} onChange={(e) => setViaJump(e.target.checked)} />}
          label="Reach this host through the jump host (backend can't reach it directly)"
        />
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        {method === "pipe" ? (
          <Button
            variant="contained"
            disabled={!certOverlay && hostPubKey.trim() === ""}
            onClick={() => onPipeFinish(certOverlay ? "" : hostPubKey.trim(), effectiveOverlay)}
          >
            Finish enrollment
          </Button>
        ) : (
          <Button
            variant="contained"
            disabled={method === "agent" || (method === "password" && password === "") || (method === "key" && privateKey.trim() === "")}
            onClick={() => onSubmit({ method, bootstrapUser, password, privateKey, keyPassphrase, sudoPassword, wgEndpoint, viaJump, skipWireGuard, overlay: overlay || undefined, pqcPolicy: pqcPolicy || undefined }, effectiveOverlay)}
          >
            Enroll
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}

// EnrollDialog streams the enrollment job's step results (provisioning the
// WireGuard peer on the jump host, the interface on the host, and verification).
interface EnrollDialogProps {
  open: boolean;
  pending: boolean;
  result: EnrollmentResult | null;
  error: string | null;
  // The transport this enrollment is provisioning. Which VPN a host uses is a
  // per-host choice, so a progress line that always said "WireGuard" was simply
  // wrong for every OpenVPN enrollment — and wrong while the operator watches it.
  overlay?: string;
  onClose: () => void;
}

function EnrollDialog({ open, pending, result, error, overlay, onClose }: EnrollDialogProps) {
  const stepColor = (s: string) =>
    s === "ok" ? "success.main" : s === "failed" ? "error.main" : s === "warning" ? "warning.main" : "text.secondary";
  const stepIcon = (s: string) =>
    s === "ok" ? "✓" : s === "failed" ? "✗" : s === "warning" ? "⚠" : "•";
  const steps = result?.job?.steps ?? [];
  const hasWarning = steps.some((s) => s.status === "warning");
  return (
    <Dialog open={open} onClose={onClose} fullWidth maxWidth="sm">
      <DialogTitle>Host enrollment</DialogTitle>
      <DialogContent dividers>
        {pending && (
          <Stack direction="row" spacing={2} alignItems="center" sx={{ py: 2 }}>
            <CircularProgress size={22} />
            <Typography>Provisioning {overlayLabel(overlay)} and trust over SSH…</Typography>
          </Stack>
        )}
        {error && <Alert severity="error">{error}</Alert>}
        {result && (
          <>
            <Alert severity={hasWarning ? "warning" : "success"} sx={{ mb: 2 }}>
              Enrolled on <b>{overlayLabel(overlay)}</b>. Overlay address <b>{result.wgAddress}</b>; interface up on the host.
              {hasWarning && " Connectivity warning — see steps below."}
            </Alert>
            <List dense>
              {steps.map((st, i) => (
                <ListItem key={i} disableGutters>
                  <ListItemText
                    primary={
                      <Typography sx={{ color: stepColor(st.status) }}>
                        {stepIcon(st.status)} {st.name}
                      </Typography>
                    }
                    secondary={st.detail}
                  />
                </ListItem>
              ))}
            </List>
          </>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={pending}>Close</Button>
      </DialogActions>
    </Dialog>
  );
}
