// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { DetectionsPage } from "./DetectionsPage";
import { detectionSummary, listDetections, setDetectionState, type Detection } from "../api/detections";

vi.mock("../api/detections", async (orig) => ({
  ...(await orig<typeof import("../api/detections")>()),
  listDetections: vi.fn(), detectionSummary: vi.fn(), setDetectionState: vi.fn(),
}));

const base: Detection = {
  id: "1", hostId: "h1", hostname: "web-01", source: "filescan", severity: "high", title: "Matches Evil",
  subject: "/tmp/evil", detail: "", attrs: {}, occurrences: 1, firstSeen: "2026-01-01T00:00:00Z",
  lastSeen: "2026-01-01T00:00:00Z", state: "open", note: "", stateBy: "", stateAt: "2026-01-01T00:00:00Z",
};
const other: Detection = { ...base, id: "2", hostname: "decoy", source: "honeypot", title: "Honeypot SSH opened", subject: "192.0.2.9" };
const counts = { open: 2, acknowledged: 0, resolved: 0, ignored: 0 };

function show() {
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><DetectionsPage /></QueryClientProvider>);
}

describe("DetectionsPage", () => {
  afterEach(() => { cleanup(); vi.clearAllMocks(); });

  it("acts only on what is selected and still in view", async () => {
    vi.mocked(listDetections).mockResolvedValue([base, other]);
    vi.mocked(detectionSummary).mockResolvedValue({ counts, reporters: [] });
    vi.mocked(setDetectionState).mockResolvedValue(1);
    show();
    await screen.findByText("Matches Evil");
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all" }));
    fireEvent.change(screen.getByLabelText("Search"), { target: { value: "192.0.2.9" } });
    // Filtering drops the selection: a hidden row must not be resolved by surprise.
    fireEvent.click(screen.getByRole("checkbox", { name: "Select Honeypot SSH opened" }));
    fireEvent.click(screen.getByRole("button", { name: "Resolve (1)" }));
    fireEvent.change(screen.getByLabelText("Note (optional)"), { target: { value: "me" } });
    fireEvent.click(screen.getByRole("button", { name: "Resolve" }));
    await waitFor(() => expect(setDetectionState).toHaveBeenCalledWith(["2"], "resolved", "me"));
  });

  it("does not call an unwatched fleet clean, and names a tool that has stopped", async () => {
    vi.mocked(listDetections).mockResolvedValue([]);
    vi.mocked(detectionSummary).mockResolvedValue({ counts: { ...counts, open: 0 }, reporters: [] });
    show();
    await screen.findByText(/nothing has been checked/);
    cleanup();
    vi.mocked(detectionSummary).mockResolvedValue({
      counts: { ...counts, open: 0 },
      reporters: [{ hostId: "h1", hostname: "web-01", source: "filescan", generatedAt: base.lastSeen, collectedAt: base.lastSeen, stale: true, stats: {}, open: 0 }],
    });
    show();
    await screen.findByText(/Not reporting properly: web-01 \(File scan\)/);
  });
});
