import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach } from "vitest";

// Switching Provenance to "require" cuts it off from every host that cannot do
// ML-KEM. The card exists so that is seen BEFORE the switch: the blocking hosts
// are named in a confirmation, and nothing is saved until it is answered.

vi.mock("../../api/pqc", async (orig) => ({
  ...(await orig<typeof import("../../api/pqc")>()),
  getPQCReadiness: vi.fn(), reconcileJumpPQC: vi.fn(),
}));
vi.mock("../../api/runtimeSettings", async (orig) => ({
  ...(await orig<typeof import("../../api/runtimeSettings")>()),
  saveRuntimeSettings: vi.fn(),
}));
import { getPQCReadiness, type HostReadiness, type PQCReadiness } from "../../api/pqc";
import { saveRuntimeSettings } from "../../api/runtimeSettings";
import { PostQuantumCard } from "./PostQuantumCard";

function host(over: Partial<HostReadiness>): HostReadiness {
  return {
    hostId: over.hostname ?? "h", hostname: "h", enrolled: true, protocol: "ssh", authMethod: "prov_cert",
    policy: "", appliedPolicy: "", applySteps: [], hasWgPsk: false, effective: "prefer", eligible: true,
    postQuantum: "yes", capable: "yes", requireBlocks: false, notes: [], ...over,
  };
}

function readiness(hosts: HostReadiness[], jumpCapable = true): PQCReadiness {
  return {
    mode: "prefer", fips: false,
    jumpKex: { kex: "mlkem768x25519-sha256", at: "2026-12-15T00:00:00Z" },
    jump: { checkedAt: "", mode: "prefer", openssh: "OpenSSH_10.0p2", openssl: "OpenSSL 3.5.10", capable: jumpCapable,
      sshdKex: "", ovpnServer: "", changed: false, description: "OpenSSH_10.0p2; ML-KEM capable" },
    hosts,
    counts: { hosts: hosts.length, postQuantum: hosts.filter((h) => h.postQuantum === "yes").length,
      classical: hosts.filter((h) => h.postQuantum === "no").length, unknown: 0,
      requireBlocks: hosts.filter((h) => h.requireBlocks).length, wgHosts: 0, wgWithPsk: 0 },
    covered: ["SSH"], limits: ["Signatures"],
  };
}

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}><PostQuantumCard /></QueryClientProvider>);
}

async function chooseRequire() {
  const select = await screen.findByLabelText("Provenance's mode");
  fireEvent.mouseDown(select);
  fireEvent.click(await screen.findByRole("option", { name: "Require" }));
  fireEvent.click(screen.getByRole("button", { name: "Save mode" }));
}

describe("the post-quantum card", () => {
  beforeEach(() => {
    vi.mocked(saveRuntimeSettings).mockReset().mockResolvedValue([]);
  });

  it("names the hosts require would cut off, and saves nothing until confirmed", async () => {
    vi.mocked(getPQCReadiness).mockResolvedValue(readiness([
      host({ hostname: "debian13" }),
      host({ hostname: "legacy-ubuntu", postQuantum: "no", capable: "no", requireBlocks: true,
        opensshVersion: "OpenSSH_8.9p1 Ubuntu-3" }),
    ]));
    renderCard();
    await chooseRequire();
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/legacy-ubuntu/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/debian13/)).not.toBeInTheDocument();
    expect(saveRuntimeSettings).not.toHaveBeenCalled();

    fireEvent.click(within(dialog).getByRole("button", { name: "Require anyway" }));
    await waitFor(() => expect(saveRuntimeSettings).toHaveBeenCalledWith({ "security.pqc_mode": "require" }));
  });

  it("warns that a jump host without ML-KEM would reach nothing", async () => {
    vi.mocked(getPQCReadiness).mockResolvedValue(readiness([host({ hostname: "debian13" })], false));
    renderCard();
    await chooseRequire();
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Provenance would reach no host at all/)).toBeInTheDocument();
  });

  it("saves require straight away when every host is ready", async () => {
    vi.mocked(getPQCReadiness).mockResolvedValue(readiness([host({ hostname: "debian13" })]));
    renderCard();
    await chooseRequire();
    await waitFor(() => expect(saveRuntimeSettings).toHaveBeenCalledWith({ "security.pqc_mode": "require" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("shows what each host actually negotiated, classical marked as such", async () => {
    vi.mocked(getPQCReadiness).mockResolvedValue(readiness([
      host({ hostname: "a", sshKex: "mlkem768x25519-sha256" }),
      host({ hostname: "b", sshKex: "curve25519-sha256", postQuantum: "no" }),
    ]));
    renderCard();
    // The jump host's chip and host a's both show the hybrid.
    expect((await screen.findAllByText("mlkem768x25519-sha256")).length).toBe(2);
    expect(screen.getByText("curve25519-sha256")).toBeInTheDocument();
  });
});
