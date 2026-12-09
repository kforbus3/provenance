import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach } from "vitest";

// "7 stored" on the Health page described seven copies on one disk. The card sets
// where the copies go and says whether the last one got there.

vi.mock("../../api/backups", () => ({
  getBackupPolicy: vi.fn(), saveBackupPolicy: vi.fn(), getOffsiteStatus: vi.fn(), copyOffsiteNow: vi.fn(),
}));
vi.mock("../../api/hosts", () => ({ listHosts: vi.fn() }));
import { getBackupPolicy, getOffsiteStatus, saveBackupPolicy } from "../../api/backups";
import { listHosts } from "../../api/hosts";
import { OffsiteBackupCard } from "./OffsiteBackupCard";

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}><OffsiteBackupCard /></QueryClientProvider>);
}

describe("the off-box copies card", () => {
  beforeEach(() => {
    vi.mocked(listHosts).mockResolvedValue({ hosts: [{ id: "h1", hostname: "nas", protocol: "ssh" }], count: 1 } as never);
  });

  it("saves the target alongside the schedule it did not change", async () => {
    vi.mocked(getBackupPolicy).mockResolvedValue({ enabled: true, intervalHours: 24, retentionCount: 7,
      offsite: { enabled: true, hostId: "h1", path: "/mnt/p03/prov", keep: 0 } });
    vi.mocked(getOffsiteStatus).mockResolvedValue({});
    vi.mocked(saveBackupPolicy).mockResolvedValue({ enabled: true, intervalHours: 24, retentionCount: 7 });
    renderCard();
    const path = await screen.findByDisplayValue("/mnt/p03/prov");
    fireEvent.change(path, { target: { value: "/mnt/p03/backups/provenance" } });
    fireEvent.click(screen.getByText("Save"));
    await waitFor(() => expect(saveBackupPolicy).toHaveBeenCalledWith({ enabled: true, intervalHours: 24,
      retentionCount: 7, offsite: { enabled: true, hostId: "h1", path: "/mnt/p03/backups/provenance", keep: 0 } }));
  });

  it("says when the copies are failing, and since when", async () => {
    vi.mocked(getBackupPolicy).mockResolvedValue({ enabled: true, intervalHours: 24, retentionCount: 7,
      offsite: { enabled: true, hostId: "h1", path: "/mnt/p03/prov", keep: 0 } });
    vi.mocked(getOffsiteStatus).mockResolvedValue({ lastError: "reaching nas: i/o timeout", errorSince: "2026-12-09T03:00:00Z" });
    renderCard();
    expect(await screen.findByText(/The last copy failed .*reaching nas: i\/o timeout/)).toBeInTheDocument();
  });
});
