import { formatDateTime } from "../lib/datetime";
import { api } from "./client";

// Host inventory types mirror backend/internal/models/models.go (camelCase JSON).
// What a host actually has bound. The half vulnerability scanning cannot see:
// grype reads the package database and reports that a vulnerable openssl is
// installed, with no way to say whether anything is serving on it.
export interface ListeningPort {
  proto: string;
  address: string;
  port: number;
  process?: string;
  exposed: boolean;
}

export interface HostInventory {
  osName: string;
  osVersion: string;
  kernelVersion: string;
  architecture: string;
  sshVersion: string;
  cpuCount: number;
  memoryMb: number;
  collectedAt?: string;
  updatesAvailable?: number;
  securityUpdates?: number;
  updatesCheckedAt?: string;
  listeningPorts?: ListeningPort[];
  portsCheckedAt?: string;
  updatePackages?: PendingUpdate[];
  containers?: Container[];
  // Why the container list is what it is. An empty list means "nothing running"
  // ONLY when this says ok — the monitor runs without sudo and Docker's socket is
  // root-owned, so a host whose monitor account lacks access answers nothing.
  containersStatus?: "" | "ok" | "no_docker" | "no_access" | "unreachable";
  // WHY, in the probe's own words. "no_access" has two causes needing opposite
  // actions — an account missing from the socket's group, or a daemon that is not
  // running — and the group is not called "docker" on every distribution.
  containersDetail?: string;
  containersCheckedAt?: string;
  // Installed changes (a kernel, the C library) waiting for the next boot. Until
  // then the host runs the old code, whatever the pending-update count says.
  // Undefined = not checked yet.
  rebootRequired?: boolean;
  rebootReason?: string;
  rebootRequiredSince?: string;
  newestKernel?: string;
  rebootCheckedAt?: string;
}

// One running container on a host.
export interface Container {
  id: string;
  name: string;
  image: string;
  repository?: string;
  tag?: string;
  // What is ACTUALLY running: a tag moves, a digest does not.
  digest?: string;
  state?: string;
  status?: string;
  ports?: string;
}

// One upgradable package on a host (collected alongside the update counts).
export interface PendingUpdate {
  package: string;
  newVersion?: string;
  security?: boolean;
}

export interface HostStatus {
  status: string; // online|offline|unknown
  sshOk: boolean;
  wgOk: boolean;
  latencyMs?: number;
  uptimeSeconds?: number;
  lastSuccessAt?: string;
  lastFailureAt?: string;
  lastError?: string;
  checkedAt?: string;
}

export interface DiskFS {
  mount: string;
  sizeBytes: number;
  usedBytes: number;
  availBytes: number;
  usePct: number;
}

export interface NetInterface {
  name: string;
  addrs: string[];
}

export interface HostNetwork {
  interfaces?: NetInterface[];
  primaryIp?: string;
  defaultGateway?: string;
  defaultIface?: string;
}

export interface HostMetrics {
  disk?: DiskFS[];
  minDiskFreePct?: number;
  memTotalMb: number;
  memAvailableMb: number;
  memUsedPct?: number;
  load1?: number;
  load5?: number;
  load15?: number;
  loadPerCore?: number;
  network?: HostNetwork;
  primaryIp?: string;
  collectedAt?: string;
}

export interface Host {
  id: string;
  hostname: string;
  description: string;
  environment: string;
  owner: string;
  address?: string;
  wgAddress?: string;
  // VPN overlay this host was last enrolled onto: "" / undefined = deployment
  // default, otherwise wireguard | openvpn.
  overlay?: "" | "wireguard" | "openvpn";
  sshPort: number;
  sshUser: string;
  tags: string[];
  authMethod: string; // prov_cert | vault_password | vault_ssh_key
  credentialId?: string | null;
  protocol: string; // ssh | rdp
  rdpPort: number;
  rdpOptions?: RDPOptions;
  options?: HostOptions;
  enrolled: boolean;
  createdAt: string;
  updatedAt: string;
  maintenanceUntil?: string;
  groups?: string[];
  inventory?: HostInventory;
  status?: HostStatus;
  metrics?: HostMetrics;
}

export interface HostListResponse {
  hosts: Host[];
  count: number;
}

// HostInput is the create/update payload accepted by the backend.
export interface HostInput {
  hostname: string;
  description: string;
  environment: string;
  owner: string;
  address: string;
  wgAddress: string;
  sshPort: number;
  sshUser: string;
  tags: string[];
  authMethod?: string;
  credentialId?: string | null;
  protocol?: string;
  rdpPort?: number;
  rdpOptions?: RDPOptions;
  options?: HostOptions;
}

// HostOptions are generic per-host device options. deviceType "routeros" marks a MikroTik
// host managed over its binary API (a playbook run tunnels the API port through the jump).
// routerOsApi is the legacy flag kept for hosts configured before the device-type selector.
export interface HostOptions {
  deviceType?: string; // "" (generic) | "routeros"
  apiPort?: number;
  routerOsApi?: boolean;
}

// RDPOptions are per-host display/security and clipboard settings for RDP hosts.
// Zero/empty values mean "use guacd defaults". Clipboard is off unless opted in.
export interface RDPOptions {
  security?: string; // any | nla | tls | rdp | vmconnect
  colorDepth?: number; // 0 | 8 | 16 | 24 | 32
  width?: number; // 0 = fit to the browser window
  height?: number;
  dpi?: number; // 0 = default (96)
  disableAudio?: boolean;
  enableTheming?: boolean; // wallpaper + theming + font smoothing
  domain?: string;
  clipboardCopy?: boolean; // allow remote -> local
  clipboardPaste?: boolean; // allow local -> remote
  enableDrive?: boolean; // expose a virtual drive for file transfer
  driveUpload?: boolean; // allow browser -> drive
  driveDownload?: boolean; // allow drive -> browser
}

export async function listHosts(): Promise<HostListResponse> {
  const { data } = await api.get<HostListResponse>("/api/v1/hosts");
  return data;
}

export async function getHost(id: string): Promise<Host> {
  const { data } = await api.get<Host>(`/api/v1/hosts/${id}`);
  return data;
}

export async function createHost(input: HostInput): Promise<Host> {
  const { data } = await api.post<Host>("/api/v1/hosts", input);
  return data;
}

export async function updateHost(id: string, input: HostInput): Promise<Host> {
  const { data } = await api.put<Host>(`/api/v1/hosts/${id}`, input);
  return data;
}

// Teardown is opt-in: it removes Provenance's accounts and SSH trust from the machine,
// which is a lockout where Provenance was the only administrative access. Omitting the
// parameter leaves the host provisioned.
export interface DeleteHostResult {
  teardownRequested: boolean;
  teardownStarted?: boolean;
  teardownError?: string;
  // The jump-host half: the peer that keeps the deleted host's tunnel alive. Set
  // when it could not be retired, which leaves the host reachable on the overlay.
  overlayError?: string;
  // Certificate-overlay hosts only: how many client certificates were revoked, and
  // why not, if that failed. A certificate that is still valid can reconnect even
  // after the host's copy is wiped.
  certificatesRevoked?: number;
  revokeError?: string;
}

export async function deleteHost(id: string, teardown = false): Promise<DeleteHostResult> {
  const { data } = await api.delete<DeleteHostResult>(
    `/api/v1/hosts/${id}${teardown ? "?teardown=true" : ""}`,
  );
  return data ?? { teardownRequested: teardown };
}

// One VPN transport's address plan. The two overlays are separate subnets on
// purpose — they terminate on the same jump host, so a shared subnet would give it
// two routes for one prefix and strand every host behind the losing interface.
export interface OverlayPlan {
  name: string;      // "wireguard" | "openvpn"
  subnet: string;    // CIDR hosts are numbered from
  jumpIp: string;    // jump host's address on this overlay
  port: number;      // port managed hosts dial (must be open on the firewall)
  protocol: string;  // "udp"
}

export interface NextWG {
  // WireGuard's pool, kept at the top level for the create dialog that has always
  // read these two fields.
  nextWgAddress: string;
  subnet: string;
  jumpEndpoint: string;
  // The deployment's default VPN overlay (PROV_OVERLAY), already resolved —
  // what "Deployment default" in the enroll dialog means for this install.
  overlay?: string;
  // Every transport this deployment can enroll a host onto, and what each pool
  // would hand out next. Keyed by overlay name.
  overlays?: OverlayPlan[];
  nextAddress?: Record<string, string>;
  exhausted?: boolean;
  exhaustedOverlays?: Record<string, boolean>;
}

// nextWGAddress returns what auto-assignment would pick from the overlay pool.
export async function nextWGAddress(): Promise<NextWG> {
  const { data } = await api.get<NextWG>("/api/v1/hosts/wg/next");
  return data;
}

export type HostStatusStats = Record<string, number>;

export interface WindowsSoftware {
  name: string;
  version?: string;
  publisher?: string;
  collectedAt: string;
}

export async function listHostSoftware(id: string): Promise<WindowsSoftware[]> {
  const { data } = await api.get<{ software: WindowsSoftware[] }>(`/api/v1/hosts/${id}/software`);
  return data.software ?? [];
}

export async function refreshHostFacts(id: string): Promise<void> {
  await api.post(`/api/v1/hosts/${id}/refresh`);
}

export async function setHostMaintenance(id: string, minutes: number): Promise<{ maintenanceUntil: string }> {
  const { data } = await api.post<{ maintenanceUntil: string }>(`/api/v1/hosts/${id}/maintenance`, { minutes });
  return data;
}

export async function clearHostMaintenance(id: string): Promise<void> {
  await api.delete(`/api/v1/hosts/${id}/maintenance`);
}

// SSH host-key pins. A host is pinned per address it is dialed as (overlay IP,
// management address, hostname), so a rebuilt host holds several stale pins.
export interface HostKeyPin {
  host: string;
  keyType: string;
  source: string; // "tofu" | "pinned"
  fingerprint: string;
}

// listHostKeyPins returns the host-key pins held for a host (one per identity it
// is dialed as), so an operator can see what they would stop trusting.
export async function listHostKeyPins(id: string): Promise<HostKeyPin[]> {
  const { data } = await api.get<{ pins: HostKeyPin[] }>(`/api/v1/hosts/${id}/host-key`);
  return data.pins ?? [];
}

// clearHostKeyPins drops every pin for a host so the next connection re-pins the
// key it now presents — the remedy after a legitimate rebuild.
export async function clearHostKeyPins(id: string): Promise<number> {
  const { data } = await api.delete<{ cleared: number }>(`/api/v1/hosts/${id}/host-key`);
  return data.cleared;
}

// hostKeyMismatch reports whether a host's last probe failed on a host-key pin
// mismatch — the one offline cause with a specific, one-click remedy.
export function hostKeyMismatch(lastError?: string): boolean {
  return !!lastError && /does not match the pinned key/i.test(lastError);
}

// maintenanceActive reports whether a host is currently in a maintenance window.
// What the reboot check found, for a host's detail panel. Empty until the first
// check, so the row is left out rather than claiming "not needed".
export function rebootSummary(inv?: HostInventory): string {
  if (!inv || inv.rebootRequired === undefined || inv.rebootRequired === null) return "";
  if (!inv.rebootRequired) return "not needed";
  const since = inv.rebootRequiredSince ? ` since ${formatDateTime(inv.rebootRequiredSince)}` : "";
  return `pending${since}${inv.rebootReason ? ` — ${inv.rebootReason}` : ""}`;
}

export function maintenanceActive(h: { maintenanceUntil?: string }): boolean {
  return !!h.maintenanceUntil && new Date(h.maintenanceUntil).getTime() > Date.now();
}

// Bulk actions over an ad-hoc host selection. Each returns the number of hosts the
// action was applied to (the server filters to hosts the caller can access).
export async function bulkRefreshHosts(hostIds: string[]): Promise<number> {
  const { data } = await api.post<{ applied: number }>("/api/v1/hosts/bulk/refresh", { hostIds });
  return data.applied;
}
export async function bulkHostMaintenance(hostIds: string[], minutes: number): Promise<number> {
  // minutes <= 0 clears the maintenance window on every selected host.
  const { data } = await api.post<{ applied: number }>("/api/v1/hosts/bulk/maintenance", { hostIds, minutes });
  return data.applied;
}
export interface LogEnrolResult {
  runId?: string;
  playbook: string;
  hostCount: number;
  skipped: { hostname: string; reason: string }[];
}
// Point the selected hosts at the log collector by running the imported enrollment
// playbook. Needs Playbook.Run, because that is what it does.
export async function bulkEnrolLogging(hostIds: string[]): Promise<LogEnrolResult> {
  const { data } = await api.post<LogEnrolResult>("/api/v1/hosts/enroll-logging", { hostIds });
  return data;
}
export async function bulkHostTags(
  hostIds: string[], tags: { add?: string[]; remove?: string[] },
): Promise<number> {
  const { data } = await api.post<{ applied: number }>("/api/v1/hosts/bulk/tags", { hostIds, ...tags });
  return data.applied;
}

// --- Host access management (groups + direct users) ---

export interface HostAccessUser {
  id: string;
  username: string;
  displayName?: string;
  email?: string;
}

export interface HostAccess {
  groups: string[];
  users: HostAccessUser[];
}

export async function getHostAccess(id: string): Promise<HostAccess> {
  const { data } = await api.get<HostAccess>(`/api/v1/hosts/${id}/access`);
  return { groups: data.groups ?? [], users: data.users ?? [] };
}

export async function addHostUser(hostId: string, userId: string): Promise<void> {
  await api.post(`/api/v1/hosts/${hostId}/users/${userId}`);
}

export async function removeHostUser(hostId: string, userId: string): Promise<void> {
  await api.delete(`/api/v1/hosts/${hostId}/users/${userId}`);
}

export async function addHostGroup(hostId: string, groupId: string): Promise<void> {
  await api.post(`/api/v1/hosts/${hostId}/groups/${groupId}`);
}

export async function removeHostGroup(hostId: string, groupId: string): Promise<void> {
  await api.delete(`/api/v1/hosts/${hostId}/groups/${groupId}`);
}

export interface EnrollmentStep {
  name: string;
  status: string;
  detail?: string;
  timestamp: string;
}

export interface EnrollmentResult {
  job: { id: string; status: string; steps: EnrollmentStep[]; error?: string };
  wgAddress: string;
  hostPublicKey: string;
}

export interface EnrollParams {
  // "password" bootstraps a host with no prior setup (installs CA trust +
  // WireGuard over an SSH password); "key" bootstraps using an existing SSH
  // private key already trusted in the host's authorized_keys (for hosts with
  // password auth disabled); "trusted" uses the session certificate on a host
  // that already trusts the Provenance CA.
  method: "password" | "key" | "agent" | "trusted";
  bootstrapUser?: string;
  password?: string;
  // PEM private key + optional passphrase, for the "key" method.
  privateKey?: string;
  keyPassphrase?: string;
  // sudo password, when the bootstrap user has password-required sudo.
  sudoPassword?: string;
  // jump host's public WireGuard endpoint (host:port) the managed host dials.
  wgEndpoint?: string;
  // Route the bootstrap SSH connection through the jump host (for hosts the
  // backend can't reach directly but the jump host can).
  viaJump?: boolean;
  // Skip WireGuard: the host is directly reachable from the jump host (same LAN,
  // or the host that runs Provenance itself), so no overlay is set up.
  skipWireGuard?: boolean;
  // VPN overlay transport for this host: "" / undefined = deployment default,
  // otherwise wireguard | openvpn. openvpn is the FIPS (certificate-authenticated) overlay.
  overlay?: "" | "wireguard" | "openvpn";
  // Post-quantum policy set as part of enrolling: undefined/"" keeps what the host has,
  // "default" follows Provenance's mode, off | prefer | require set it.
  pqcPolicy?: "" | "default" | "off" | "prefer" | "require";
}

// Enroll installs CA trust + WireGuard on the host (when bootstrapping), sets up
// the tunnel + jump-host peer, and validates per-user certificate login.
export async function enrollHost(id: string, params: EnrollParams): Promise<EnrollmentResult> {
  const { data } = await api.post<EnrollmentResult>(`/api/v1/hosts/${id}/enroll`, params);
  return data;
}

// finishEnroll completes the no-install (ssh-pipe) flow: the operator ran the
// bootstrap script through their own ssh and pastes the host's WireGuard public
// key here; the backend adds the jump-host peer and verifies certificate login.
export async function finishEnroll(id: string, hostPublicKey: string): Promise<EnrollmentResult> {
  const { data } = await api.post<EnrollmentResult>(`/api/v1/hosts/${id}/enroll/finish`, { hostPublicKey });
  return data;
}

// Vulnerability findings for one container image, keyed by digest.
//
// Provenance-global by nature: the same digest is the same bytes everywhere, so this
// is fetched once and joined against whatever each host is running.
export interface ContainerImageScan {
  digest: string;
  image?: string;
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  dbBuilt?: string;
  // Why a scan produced nothing. An image that could not be pulled — no
  // credentials, rate limited, gone from the registry — must not read as an
  // image with no vulnerabilities.
  error?: string;
  scannedAt?: string;
  // Running, but not scanned yet. Distinct from "scanned and clean", because a
  // UI that cannot tell them apart will show the reassuring one.
  pending?: boolean;
}

export async function listContainerImages(): Promise<ContainerImageScan[]> {
  const { data } = await api.get<{ images: ContainerImageScan[] }>(`/api/v1/container-images`);
  return data.images ?? [];
}

// Starts a sweep of every container image the fleet runs; it does not wait for
// it. A fleet-wide sweep is many grype runs of tens of seconds each and cannot
// complete inside a request — it used to try, and had its later results discarded
// when the 60-second route timeout fired. Results appear through
// listContainerImages as they land.
export async function scanContainerImages(): Promise<{ started: boolean }> {
  const { data } = await api.post<{ started: boolean }>(`/api/v1/container-images/scan`);
  return data;
}

// What a bulk action over this selection would reach beyond the selection.
//
// Read-only, and asked while the operator is still deciding rather than after
// they commit — the whole value is in being shown before the confirm button.
export type BlastRadiusFinding = {
  severity: "critical" | "warning";
  kind: string;
  hostId: string;
  hostname: string;
  dependents: string[];
  inSelection: number;
  outside: number;
  message: string;
};

export async function hostBlastRadius(
  hostIds: string[],
): Promise<{ hosts: number; findings: BlastRadiusFinding[] }> {
  const { data } = await api.post<{ hosts: number; findings: BlastRadiusFinding[] }>(
    "/api/v1/hosts/bulk/blast-radius", { hostIds },
  );
  return data;
}

// Host topology: what this host stands on, and what stands on it.
export type HostDependencyKind = "hypervisor" | "storage" | "network" | "other";

export type HostDependencyEdge = {
  hostId: string;
  hostname: string;
  dependsOnId: string;
  dependsOn: string;
  kind: HostDependencyKind;
  note: string;
};

// What the host itself reports about the same question. The graph is asserted by a
// person; this is the part Provenance can check, so a recorded edge can be marked
// as seen and an unrecorded one can be offered instead of going unnoticed.
export type HostDependencyEvidence = {
  confirmations: { dependsOnId: string; kind: HostDependencyKind; evidence: string }[];
  suggestions: { dependsOnId: string; dependsOn: string; kind: HostDependencyKind; evidence: string }[];
  // A machine this host depends on that Provenance does not manage: no edge can be
  // recorded for it at all.
  unmanaged: { server: string; evidence: string }[];
  // false = this host has never reported its mounts, so there is nothing to
  // corroborate with. Not the same as corroborating nothing.
  collected: boolean;
};

export async function listHostDependencies(
  hostId: string,
): Promise<{
  dependsOn: HostDependencyEdge[];
  dependents: HostDependencyEdge[];
  evidence?: HostDependencyEvidence;
}> {
  const { data } = await api.get(`/api/v1/hosts/${hostId}/dependencies`);
  return data;
}

export async function addHostDependency(
  hostId: string, dependsOnId: string, kind: HostDependencyKind, note: string,
): Promise<void> {
  await api.post(`/api/v1/hosts/${hostId}/dependencies`, { dependsOnId, kind, note });
}

export async function removeHostDependency(
  hostId: string, dependsOnId: string, kind: string,
): Promise<void> {
  await api.delete(`/api/v1/hosts/${hostId}/dependencies`, { params: { dependsOnId, kind } });
}
