import "@testing-library/jest-dom/vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { describe, it, expect, vi, beforeEach } from "vitest";

// Home Assistant's data disk filled and only Home Assistant said so: it is not an
// enrolled host, and nothing else could see inside it. The hypervisor can.

vi.mock("../api/proxmox", () => ({
  getProxmox: vi.fn(), saveProxmoxSettings: vi.fn(), syncProxmox: vi.fn(),
}));
import { getProxmox } from "../api/proxmox";
import { ProxmoxPage } from "./ProxmoxPage";

const daysAgo = (d: number) => new Date(Date.now() - d * 86_400_000).toISOString();

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<MemoryRouter><QueryClientProvider client={qc}><ProxmoxPage /></QueryClientProvider></MemoryRouter>);
}

describe("the Proxmox page", () => {
  beforeEach(() => vi.mocked(getProxmox).mockReset());

  it("opens on the connection form until it is configured", async () => {
    vi.mocked(getProxmox).mockResolvedValue({ running: false,
      settings: { enabled: false, apiUrl: "", tokenId: "", secretSet: false }, snapshot: { guests: [], orphans: [] } });
    renderPage();
    expect(await screen.findByLabelText("API URL")).toBeInTheDocument();
    expect(screen.getByText(/pveum acl modify \/ --users provenance@pve --roles PVEAuditor/)).toBeInTheDocument();
  });

  it("shows each guest's fullest filesystem, its backup state, and orphaned storage", async () => {
    vi.mocked(getProxmox).mockResolvedValue({ running: false,
      settings: { enabled: true, apiUrl: "https://hypervisor:8006", tokenId: "provenance@pve!audit", secretSet: true },
      snapshot: {
        syncedAt: daysAgo(0), version: "9.3.1", nodes: ["hypervisor"],
        guests: [
          { vmid: 109, node: "hypervisor", name: "HomeAssistant", type: "qemu", status: "running", agent: true,
            filesystems: [{ mount: "/mnt/data", type: "ext4", total: 32 * 2 ** 30, used: 31 * 2 ** 30 }],
            backups: 2, backupJob: "sun 01:00", lastBackupAt: daysAgo(3) },
          { vmid: 124, node: "hypervisor", name: "devbox", type: "qemu", status: "running", agent: true, hostname: "devbox",
            matchBy: "address", filesystems: [], backups: 1, backupJob: "sun 01:00", lastBackupAt: daysAgo(17) },
        ],
        orphans: [{ kind: "backup", storage: "nas_backup_10g", volid: "nas_backup_10g:backup/vzdump-qemu-100.vma.zst",
          vmid: 100, size: 2 * 2 ** 30, note: "a backup of VM 100, which no longer exists" }],
      } });
    renderPage();
    await waitFor(() => expect(screen.getByText("HomeAssistant")).toBeInTheDocument());
    expect(screen.getByText("/mnt/data · 97% of 32.0 GiB")).toBeInTheDocument();
    expect(screen.getByText("not enrolled")).toBeInTheDocument();
    expect(screen.getByText(/— overdue/)).toBeInTheDocument();
    expect(screen.getByText("Storage no guest owns (2.0 GiB)")).toBeInTheDocument();
  });

  // A read-only token: Proxmox hides archives and disks from it, so last backups
  // come from the job logs. The page must say what it cannot see, and must not
  // call a VM "never backed up" when it simply cannot tell.
  it("reads a read-only token's backups from the job logs and says what it cannot see", async () => {
    const base = {
      syncedAt: daysAgo(0), version: "9.3.1", nodes: ["hypervisor"], orphans: [],
      guests: [
        { vmid: 101, node: "hypervisor", name: "GitLab", type: "qemu" as const, status: "running", agent: true, filesystems: [],
          backups: 0, backupJob: "sun 01:00", lastBackupAt: daysAgo(3) },
        { vmid: 124, node: "hypervisor", name: "devbox", type: "qemu" as const, status: "running", agent: true, filesystems: [],
          backups: 0, backupJob: "sun 01:00", lastBackupAt: daysAgo(10), backupFailedAt: daysAgo(3),
          backupError: "No space left on device" },
        { vmid: 125, node: "hypervisor", name: "IDS", type: "qemu" as const, status: "running", agent: true, filesystems: [],
          backups: 0, backupJob: "sun 01:00" },
      ],
    };
    const settings = { enabled: true, apiUrl: "https://hypervisor:8006", tokenId: "provenance@pve!audit", secretSet: true };
    vi.mocked(getProxmox).mockResolvedValue({ running: false, settings,
      snapshot: { ...base, backupHistory: true, archivesVisible: false, disksVisible: false } });
    const { unmount } = renderPage();
    await waitFor(() => expect(screen.getByText("GitLab")).toBeInTheDocument());
    expect(screen.getByText("last backup failed")).toBeInTheDocument();
    expect(screen.getByText("never backed up")).toBeInTheDocument(); // IDS: the logs were read and it is in none
    expect(screen.getByText(/This token is\s+read-only/)).toBeInTheDocument();
    unmount();

    // Nothing readable at all: unknown, not "never".
    vi.mocked(getProxmox).mockResolvedValue({ running: false, settings,
      snapshot: { ...base, backupHistory: false, archivesVisible: false, disksVisible: false } });
    renderPage();
    await waitFor(() => expect(screen.getByText("IDS")).toBeInTheDocument());
    expect(screen.queryByText("never backed up")).not.toBeInTheDocument();
    expect(screen.getByText("unknown")).toBeInTheDocument();
  });
});

