import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach } from "vitest";

// Settings → General → Side menu. It must send only the sections that changed,
// and refresh /auth/me afterwards: the sidebar reads its flags from there, and a
// switch that needs a page reload to do anything reads as broken.

vi.mock("../../api/menu", () => ({ getMenuSettings: vi.fn(), saveMenuSettings: vi.fn() }));
import { getMenuSettings, saveMenuSettings, type MenuSettings } from "../../api/menu";
import { useAuthStore } from "../../store/auth";
import { SideMenuCard } from "./SideMenuCard";

const settings: MenuSettings = {
  core: ["Dashboard", "Hosts"],
  sections: [
    { key: "proxmox", label: "Proxmox", group: "Access", help: "VMs", shown: true },
    { key: "kubernetes", label: "Kubernetes", group: "Access", help: "Clusters", shown: false },
    { key: "approvals", label: "Approvals", group: "", help: "Requests", shown: false },
  ],
};

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}><SideMenuCard /></QueryClientProvider>);
}

describe("the side menu card", () => {
  const loadMe = vi.fn().mockResolvedValue(undefined);
  beforeEach(() => {
    vi.mocked(getMenuSettings).mockReset().mockResolvedValue(settings);
    vi.mocked(saveMenuSettings).mockReset().mockResolvedValue({
      ...settings, sections: settings.sections.map((s) => (s.key === "kubernetes" ? { ...s, shown: true } : s)),
    });
    loadMe.mockClear();
    useAuthStore.setState({ loadMe } as never);
  });

  it("lists the core entries and each optional section with its state", async () => {
    renderCard();
    expect(await screen.findByText("Dashboard")).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: /Proxmox/ })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: /Kubernetes/ })).not.toBeChecked();
    expect(screen.getByText("Personal")).toBeInTheDocument(); // Approvals has no menu heading
    expect(screen.getByText(/1 of 3 shown/)).toBeInTheDocument();
  });

  it("saves only what changed, then refreshes the menu", async () => {
    renderCard();
    fireEvent.click(await screen.findByRole("checkbox", { name: /Kubernetes/ }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saveMenuSettings).toHaveBeenCalledWith({ kubernetes: true }));
    await waitFor(() => expect(loadMe).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/The menu has been updated/)).toBeInTheDocument();
  });

  it("does not count a switch flipped back as a change", async () => {
    renderCard();
    const k = await screen.findByRole("checkbox", { name: /Kubernetes/ });
    fireEvent.click(k);
    fireEvent.click(k);
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });
});
