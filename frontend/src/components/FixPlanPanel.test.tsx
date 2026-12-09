import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach } from "vitest";

// "1,349 fixable CVEs" was where the page stopped. The plan says which pending
// updates fix how many, installs exactly those, and shows the run.

vi.mock("../api/vulnscan", () => ({ getFixPlan: vi.fn(), applyFixPlan: vi.fn() }));
vi.mock("../api/commands", () => ({ getCommandRun: vi.fn() }));
import { applyFixPlan, getFixPlan } from "../api/vulnscan";
import { getCommandRun } from "../api/commands";
import { useAuthStore } from "../store/auth";
import { FixPlanPanel } from "./FixPlanPanel";

const plan = {
  scanId: "s1", hostId: "h1", hostname: "ai", scannedAt: "2026-12-09T06:30:00Z",
  fixable: 1349, fixedByUpdates: 1300, kernelCves: 1200, notOffered: 40, orphaned: 9,
  packages: [
    { name: "linux-image-amd64", toVersion: "6.12.121-1", security: true, cves: 1200, critical: 15, high: 250, kernel: true },
    { name: "libavcodec61", toVersion: "7:7.1.6-0+deb13u1", security: true, cves: 90, critical: 2, high: 10 },
    { name: "linux-headers-amd64", toVersion: "6.12.121-1", security: true, cves: 0, critical: 0, high: 0,
      companion: "headers for the new kernel, so DKMS modules are rebuilt for it" },
  ],
  rebootAfter: true, rebootPending: false, packageManager: "apt" as const, command: "apt-get install …",
};

function renderPanel() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}><FixPlanPanel scanId="s1" /></QueryClientProvider>);
}

describe("the fix plan panel", () => {
  beforeEach(() => {
    vi.mocked(getFixPlan).mockReset();
    vi.mocked(applyFixPlan).mockReset();
    vi.mocked(getCommandRun).mockReset();
  });

  it("says what the pending updates fix and installs exactly the confirmed packages", async () => {
    useAuthStore.setState({ isSuperAdmin: true } as never);
    vi.mocked(getFixPlan).mockResolvedValue(plan);
    vi.mocked(applyFixPlan).mockResolvedValue({ runId: "r1", plan });
    vi.mocked(getCommandRun).mockResolvedValue({ id: "r1", status: "completed", output: "Installing: linux-image-amd64", command: "",
      requester: "keith", targetKind: "host", targetName: "ai", hostCount: 1, error: "", createdAt: "" });
    renderPanel();
    await waitFor(() =>
      expect(screen.getByText("3 pending updates fix 1300 of the 1349 fixable CVEs (96%).")).toBeInTheDocument());
    expect(screen.getByText("1200 need a reboot")).toBeInTheDocument();
    expect(screen.getByText("40 not offered")).toBeInTheDocument();

    fireEvent.click(screen.getByText("Apply 3 updates"));
    expect(await screen.findByText(/It takes effect at the next reboot/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("Install"));
    await waitFor(() => expect(applyFixPlan).toHaveBeenCalledWith("s1",
      ["linux-image-amd64", "libavcodec61", "linux-headers-amd64"]));
    expect(await screen.findByText("Installing: linux-image-amd64")).toBeInTheDocument();
  });

  it("offers no button to someone who cannot run root commands", async () => {
    useAuthStore.setState({ isSuperAdmin: false, permissions: ["Host.Scan", "Command.Run"] } as never);
    vi.mocked(getFixPlan).mockResolvedValue(plan);
    renderPanel();
    await waitFor(() => expect(screen.getByText(/pending updates fix/)).toBeInTheDocument());
    expect(screen.queryByText("Apply 3 updates")).not.toBeInTheDocument();
  });
});
