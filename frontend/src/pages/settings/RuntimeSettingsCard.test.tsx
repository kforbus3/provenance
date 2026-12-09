import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach } from "vitest";

// Settings that were environment variables. The card must send only what changed,
// never display a secret, and say where each value comes from -- otherwise an
// operator cannot tell a value saved here from one the .env file still sets.

vi.mock("../../api/runtimeSettings", async (orig) => ({
  ...(await orig<typeof import("../../api/runtimeSettings")>()),
  getRuntimeSettings: vi.fn(), saveRuntimeSettings: vi.fn(), copyRuntimeSettingsFromEnvironment: vi.fn(),
}));
import {
  copyRuntimeSettingsFromEnvironment, getRuntimeSettings, saveRuntimeSettings, type RuntimeSetting,
} from "../../api/runtimeSettings";
import { EnvironmentSettingsCard, RuntimeSettingsCard } from "./RuntimeSettingsCard";

const base = { group: "infrastructure.jobs", help: "help", envSet: false, hasValue: true } as const;
const rows: RuntimeSetting[] = [
  { ...base, key: "jobs.playbook_timeout", env: "PROV_PLAYBOOK_TIMEOUT", label: "Playbook run time limit",
    kind: "duration", default: "30m", min: "1m", max: "24h", value: "45m", source: "environment",
    envSet: true, envValue: "45m" },
  { ...base, key: "jobs.netscan_include_jumphost", env: "PROV_NETSCAN_INCLUDE_JUMPHOST",
    label: "Include the jump host", kind: "bool", default: "false", value: "false", source: "default" },
  { ...base, key: "jobs.vuln_scan_timeout", env: "PROV_VULN_SCAN_TIMEOUT", label: "Vulnerability scan time limit",
    kind: "duration", default: "20m", value: "1h", source: "settings" },
  { ...base, group: "integrations.aldgate", key: "aldgate.password", env: "PROV_ALDGATE_PASSWORD",
    label: "Collector password", kind: "secret", default: "", value: "", source: "settings", hasValue: true },
  { ...base, group: "integrations.aldgate", key: "aldgate.user", env: "PROV_ALDGATE_USER",
    label: "Collector user", kind: "string", default: "admin", value: "admin", source: "default" },
];

function renderWith(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

describe("the runtime settings card", () => {
  beforeEach(() => {
    vi.mocked(getRuntimeSettings).mockReset().mockResolvedValue(rows);
    vi.mocked(saveRuntimeSettings).mockReset().mockResolvedValue(rows);
    vi.mocked(copyRuntimeSettingsFromEnvironment).mockReset();
  });

  it("shows its group only, with where each value comes from and its default", async () => {
    renderWith(<RuntimeSettingsCard group="infrastructure.jobs" title="Jobs and scans" />);
    expect(await screen.findByDisplayValue("45m")).toBeInTheDocument();
    expect(screen.getByText("From PROV_PLAYBOOK_TIMEOUT")).toBeInTheDocument();
    expect(screen.getByText("Set here")).toBeInTheDocument();
    expect(screen.getByText("Default")).toBeInTheDocument();
    expect(screen.getByText(/Default: 30m\. Between 1m and 24h\./)).toBeInTheDocument();
    expect(screen.queryByText("Collector password")).not.toBeInTheDocument();
  });

  it("sends only the fields that changed, and null for a reset", async () => {
    renderWith(<RuntimeSettingsCard group="infrastructure.jobs" title="Jobs and scans" />);
    const field = await screen.findByDisplayValue("45m");
    fireEvent.change(field, { target: { value: "2h" } });
    fireEvent.click(screen.getByRole("button", { name: /Go back to the default/ })); // the vuln scan limit, saved here
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saveRuntimeSettings).toHaveBeenCalledTimes(1));
    expect(vi.mocked(saveRuntimeSettings).mock.calls[0][0]).toEqual({
      "jobs.playbook_timeout": "2h", "jobs.vuln_scan_timeout": null,
    });
  });

  it("never shows a secret, and replacing or clearing one is explicit", async () => {
    renderWith(<RuntimeSettingsCard group="integrations.aldgate" title="Log collector" />);
    const pw = await screen.findByLabelText("Collector password");
    expect(pw).toHaveValue("");
    expect(pw).toHaveAttribute("type", "password");
    expect(pw).toHaveAttribute("placeholder", expect.stringMatching(/set/));
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saveRuntimeSettings).toHaveBeenCalledTimes(1));
    expect(vi.mocked(saveRuntimeSettings).mock.calls[0][0]).toEqual({ "aldgate.password": "" });
  });

  it("shows the server's reason when a value is refused", async () => {
    vi.mocked(saveRuntimeSettings).mockRejectedValue({
      response: { data: { error: "invalid setting: Playbook run time limit: must be at most 24h" } },
    });
    renderWith(<RuntimeSettingsCard group="infrastructure.jobs" title="Jobs and scans" />);
    fireEvent.change(await screen.findByDisplayValue("45m"), { target: { value: "99h" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/must be at most 24h/)).toBeInTheDocument();
  });

  it("saves nothing until something changes", async () => {
    renderWith(<RuntimeSettingsCard group="infrastructure.jobs" title="Jobs and scans" />);
    await screen.findByDisplayValue("45m");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });
});

describe("the settings-from-the-environment card", () => {
  beforeEach(() => {
    vi.mocked(getRuntimeSettings).mockReset().mockResolvedValue(rows);
    vi.mocked(copyRuntimeSettingsFromEnvironment).mockReset().mockResolvedValue(["PROV_PLAYBOOK_TIMEOUT"]);
  });

  it("lists what the environment still sets and copies it on request", async () => {
    renderWith(<EnvironmentSettingsCard />);
    expect(await screen.findByText("PROV_PLAYBOOK_TIMEOUT")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Copy environment values/ }));
    expect(await screen.findByText(/can now be deleted from \.env: PROV_PLAYBOOK_TIMEOUT/)).toBeInTheDocument();
    expect(copyRuntimeSettingsFromEnvironment).toHaveBeenCalledTimes(1);
  });
});
