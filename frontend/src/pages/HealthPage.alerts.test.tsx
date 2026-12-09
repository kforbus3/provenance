import "@testing-library/jest-dom/vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach } from "vitest";

import { ActiveAlertsCard } from "./HealthPage";

// A disk filled on a host nobody had open: the dashboard drew the card, nothing
// sent it. The alert evaluator now announces conditions, and this card is where
// the same list can be read -- including the ones that went nowhere because their
// event has no notification route, which is otherwise indistinguishable from
// "nothing is wrong".

vi.mock("../api/health", () => ({ getActiveAlerts: vi.fn(), getSystemHealth: vi.fn() }));
import { getActiveAlerts } from "../api/health";

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}><ActiveAlertsCard /></QueryClientProvider>);
}

describe("the active alerts card", () => {
  beforeEach(() => vi.mocked(getActiveAlerts).mockReset());

  it("lists each condition and marks the ones never sent", async () => {
    vi.mocked(getActiveAlerts).mockResolvedValue([
      { key: "disk:h1", source: "disk", eventType: "host.disk", level: "critical",
        title: "devbox: disk 4% free", body: "Only 4% free on the tightest filesystem.",
        since: "2026-12-09T10:00:00Z", lastSeenAt: "2026-12-09T10:05:00Z",
        notifiedLevel: "critical", lastNotifiedAt: "2026-12-09T10:00:00Z" },
      { key: "container:h2/sonarr", source: "container", eventType: "container.unhealthy", level: "warning",
        title: "docker: container sonarr is failing its healthcheck", body: "",
        since: "2026-12-09T10:00:00Z", lastSeenAt: "2026-12-09T10:05:00Z", notifiedLevel: "" },
    ]);
    renderCard();
    await waitFor(() => expect(screen.getByText("devbox: disk 4% free")).toBeInTheDocument());
    expect(screen.getByText("docker: container sonarr is failing its healthcheck")).toBeInTheDocument();
    expect(screen.getAllByText("not sent")).toHaveLength(1);
    expect(screen.getByText("2")).toBeInTheDocument();
  });

  it("says so when there is nothing", async () => {
    vi.mocked(getActiveAlerts).mockResolvedValue([]);
    renderCard();
    await waitFor(() => expect(screen.getByText("Nothing to report.")).toBeInTheDocument());
  });
});
