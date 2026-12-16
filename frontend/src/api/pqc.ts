import { api } from "./client";

// Post-quantum key exchange (backend package pqc). Provenance's own mode is the
// runtime setting "security.pqc_mode"; each host also has a policy of its own,
// applied to its sshd and its overlay tunnel through a verified change.

export type PQCMode = "off" | "prefer" | "require";
export type PQCPolicy = "" | PQCMode; // "" = follow Provenance's mode

export interface HostPQCState {
  hostId: string;
  policy: PQCPolicy;
  appliedPolicy: string;
  appliedAt?: string;
  applyError?: string;
  applySteps: string[];
  opensshVersion?: string;
  opensslVersion?: string;
  sshdKex?: string;
  mlkemCapable?: boolean;
  sshKex?: string;
  sshKexAt?: string;
  overlayState?: string;
  hasWgPsk: boolean;
  wgPskSetAt?: string;
  wgPskKex?: string;
}

export interface ApplyResult {
  host: string;
  policy: string;
  effective: string;
  sshKex: string;
  sshdKex: string;
  overlay: string;
  steps: string[];
  warnings: string[];
}

export interface ApplyOutcome {
  running: boolean;
  startedAt: string;
  finishedAt?: string;
  result?: ApplyResult;
  error?: string;
}

export interface HostPQCResponse extends HostPQCState {
  effective: PQCMode;
  eligible: boolean;
  reason?: string;
  outcome?: ApplyOutcome;
}

export interface HostReadiness extends HostPQCState {
  hostname: string;
  enrolled: boolean;
  protocol: string;
  authMethod: string;
  deviceType?: string;
  overlay?: string;
  wgAddress?: string;
  osName?: string;
  osVersion?: string;
  sshVersion?: string;
  status?: string;
  effective: PQCMode;
  eligible: boolean;
  reason?: string;
  postQuantum: "yes" | "no" | "unknown";
  capable: "yes" | "no" | "unknown";
  requireBlocks: boolean;
  notes: string[];
}

export interface JumpStatus {
  checkedAt: string;
  mode: string;
  openssh: string;
  openssl: string;
  capable: boolean;
  sshdKex: string;
  ovpnServer: string;
  changed: boolean;
  error?: string;
  description: string;
}

export interface PQCReadiness {
  mode: PQCMode;
  fips: boolean;
  jumpKex: { kex: string; at: string };
  jump: JumpStatus;
  hosts: HostReadiness[];
  counts: {
    hosts: number;
    postQuantum: number;
    classical: number;
    unknown: number;
    requireBlocks: number;
    wgHosts: number;
    wgWithPsk: number;
  };
  covered: string[];
  limits: string[];
}

export async function getPQCReadiness(): Promise<PQCReadiness> {
  const { data } = await api.get<PQCReadiness>("/api/v1/system/pqc");
  return data;
}

export async function reconcileJumpPQC(): Promise<JumpStatus> {
  const { data } = await api.post<JumpStatus>("/api/v1/system/pqc/reconcile-jump");
  return data;
}

export async function getHostPQC(hostId: string): Promise<HostPQCResponse> {
  const { data } = await api.get<HostPQCResponse>(`/api/v1/hosts/${hostId}/pqc`);
  return data;
}

// Starts an apply; the server answers 202 at once. Poll getHostPQC until
// outcome.running is false.
export async function applyHostPQC(
  hostId: string,
  policy: PQCPolicy,
  confirmControlPlane = false,
): Promise<void> {
  await api.post(`/api/v1/hosts/${hostId}/pqc`, { policy, confirmControlPlane });
}

export function isPostQuantumKex(kex?: string): boolean {
  return !!kex && (kex.startsWith("mlkem") || kex.startsWith("sntrup"));
}

export const PQC_MODE_LABEL: Record<PQCMode, string> = {
  off: "Off",
  prefer: "Prefer",
  require: "Require",
};

export function policyLabel(p: PQCPolicy, effective?: PQCMode): string {
  if (p === "") return effective ? `Follow Provenance (${PQC_MODE_LABEL[effective]})` : "Follow Provenance";
  return PQC_MODE_LABEL[p];
}
