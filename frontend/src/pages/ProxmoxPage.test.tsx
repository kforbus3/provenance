import "@testing-library/jest-dom/vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { describe, it, expect, vi, beforeEach } from "vitest";

// Home Assistant's data disk filled and only Home Assistant said so: it is not an
// enrolled host, and nothing else could see inside it. The hypervisor can.

vi.mock("../api/proxmox", () => ({
  getProxmox: vi.fn(), saveProxmoxSettings: vi.fn(), fetchProxmoxFingerprint: vi.fn(), syncProxmox: vi.fn(),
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
      settings: { enabled: true, apiUrl: "https://vhost:8006", tokenId: "provenance@pve!audit", secretSet: true },
      snapshot: {
        syncedAt: daysAgo(0), version: "9.3.1", nodes: ["vhost"],
        guests: [
          { vmid: 109, node: "vhost", name: "HomeAssistant", type: "qemu", status: "running", agent: true,
            filesystems: [{ mount: "/mnt/data", type: "ext4", total: 32 * 2 ** 30, used: 31 * 2 ** 30 }],
            backups: 2, backupJob: "sun 01:00", lastBackupAt: daysAgo(3) },
          { vmid: 124, node: "vhost", name: "devbox", type: "qemu", status: "running", agent: true, hostname: "devbox",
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
});
