import { api } from "./client";

// Proxmox VE: the hypervisor's view of the guests (backend package proxmox).

export interface ProxmoxSettings {
  enabled: boolean;
  apiUrl: string;
  tokenId: string;
  // The cluster CA (/etc/pve/pve-root-ca.pem) the node's certificate is verified against.
  caCert?: string;
  secretSet: boolean;
}

export interface ProxmoxFilesystem { mount: string; type: string; total: number; used: number }

export interface ProxmoxGuest {
  vmid: number;
  node: string;
  name: string;
  type: "qemu" | "lxc";
  status: string;
  template?: boolean;
  maxDisk?: number;
  hostId?: string;
  hostname?: string;
  matchBy?: "address" | "name";
  agent: boolean;
  agentError?: string;
  filesystems?: ProxmoxFilesystem[];
  ips?: string[];
  lastBackupAt?: string;
  backups: number;
  backupBytes?: number;
  backupJob?: string;
  backupFailedAt?: string; // the newest failed backup, when newer than the last success
  backupError?: string;
}

export interface ProxmoxOrphan {
  kind: "disk" | "detached" | "backup";
  storage: string;
  volid: string;
  vmid?: number;
  size: number;
  created?: string;
  note: string;
}

export interface ProxmoxSnapshot {
  syncedAt?: string;
  error?: string;
  errorSince?: string;
  version?: string;
  nodes?: string[];
  guests: ProxmoxGuest[];
  orphans: ProxmoxOrphan[];
  // What the token could see. Proxmox lists backup archives only to a token with
  // Datastore.AllocateSpace and VM.Backup, and disk volumes only with
  // VM.Config.Disk; a read-only token gets empty lists, so last backups come from
  // the backup jobs' task logs (backupHistory) and orphans are not known.
  backupHistory?: boolean;
  archivesVisible?: boolean;
  disksVisible?: boolean;
}

export async function getProxmox(): Promise<{ settings: ProxmoxSettings; snapshot: ProxmoxSnapshot; running: boolean }> {
  const { data } = await api.get("/api/v1/proxmox");
  return data;
}

// tokenSecret is write-only: send it to set or replace the secret, omit it to keep the stored one.
export async function saveProxmoxSettings(s: {
  enabled: boolean; apiUrl: string; tokenId: string; caCert?: string; tokenSecret?: string;
}): Promise<ProxmoxSettings> {
  const { data } = await api.put<ProxmoxSettings>("/api/v1/proxmox/settings", s);
  return data;
}

export async function syncProxmox(): Promise<void> {
  await api.post("/api/v1/proxmox/sync", {});
}
