import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

// An apply runs on the server after the request returns (its failure paths wait out
// a change undoing itself), so the dialog must poll for the outcome and report a
// failure as "host left as it was" -- never as applied.

vi.mock("../api/pqc", async (orig) => ({
  ...(await orig<typeof import("../api/pqc")>()),
  applyHostPQC: vi.fn(), getHostPQC: vi.fn(),
}));
import { applyHostPQC, getHostPQC, type HostPQCResponse } from "../api/pqc";
import { PostQuantumDialog } from "./PostQuantumDialog";

const base: HostPQCResponse = {
  hostId: "h1", policy: "require", appliedPolicy: "", applySteps: [], hasWgPsk: false,
  effective: "require", eligible: true,
};

function renderDialog() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <PostQuantumDialog open onClose={() => {}} hosts={[{ id: "h1", hostname: "debian13" }]} />
    </QueryClientProvider>,
  );
}

describe("the post-quantum apply dialog", () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.mocked(applyHostPQC).mockReset().mockResolvedValue(undefined);
    vi.mocked(getHostPQC).mockReset();
  });
  afterEach(() => vi.useRealTimers());

  it("polls until the apply finishes and shows its steps", async () => {
    vi.mocked(getHostPQC)
      .mockResolvedValueOnce({ ...base, outcome: { running: true, startedAt: "" } })
      .mockResolvedValue({ ...base, outcome: { running: false, startedAt: "", result: {
        host: "debian13", policy: "require", effective: "require", sshKex: "mlkem768x25519-sha256",
        sshdKex: "mlkem768x25519-sha256", overlay: "psk",
        steps: ["verified: a classical-only connection is refused"], warnings: [] } } });
    renderDialog();
    fireEvent.mouseDown(screen.getByLabelText("Policy"));
    fireEvent.click(await screen.findByRole("option", { name: "Require post-quantum" }));
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(applyHostPQC).toHaveBeenCalledWith("h1", "require", false));
    await vi.advanceTimersByTimeAsync(5000);
    expect(await screen.findByText("applied: require")).toBeInTheDocument();
    expect(screen.getByText(/classical-only connection is refused/)).toBeInTheDocument();
  });

  it("reports a failed apply as not applied, with the reason", async () => {
    vi.mocked(getHostPQC).mockResolvedValue({ ...base, outcome: { running: false, startedAt: "",
      error: "debian12 runs OpenSSH_9.2p1, which has no ML-KEM key exchange" } });
    renderDialog();
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    await vi.advanceTimersByTimeAsync(3000);
    expect(await screen.findByText("not applied — host left as it was")).toBeInTheDocument();
    expect(screen.getByText(/has no ML-KEM key exchange/)).toBeInTheDocument();
    expect(screen.queryByText(/^applied:/)).not.toBeInTheDocument();
  });
});
