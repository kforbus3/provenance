import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach } from "vitest";

// A mirror whose sync "succeeded" for days while its security suite never
// changed made the fleet look patched. The card says, per suite, whether the
// mirror matches upstream -- and how much was compared to say so.

vi.mock("../../api/aptMirrors", async (orig) => ({
  ...(await orig<typeof import("../../api/aptMirrors")>()),
  getAptMirrors: vi.fn(), saveAptMirrorSettings: vi.fn(), checkAptMirrorsNow: vi.fn(),
}));
import { getAptMirrors, saveAptMirrorSettings } from "../../api/aptMirrors";
import { AptMirrorsCard } from "./AptMirrorsCard";

const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
const repo = "http://repo.homenet.com/";

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}><AptMirrorsCard /></QueryClientProvider>);
}

describe("the package mirror freshness card", () => {
  beforeEach(() => { vi.mocked(getAptMirrors).mockReset(); vi.mocked(saveAptMirrorSettings).mockReset(); });

  it("shows each suite's verdict, with the evidence behind 'current'", async () => {
    vi.mocked(getAptMirrors).mockResolvedValue({
      settings: { disabled: false }, running: false,
      suites: [
        { mirrorUri: repo, suite: "trixie", components: ["main"], archs: ["amd64"], hosts: 14, upstream: "https://deb.debian.org/debian" },
        { mirrorUri: repo, suite: "trixie-security", components: ["main"], archs: ["amd64"], hosts: 14, upstream: "https://security.debian.org/debian-security" },
        { mirrorUri: "https://download.docker.com/linux/debian/", suite: "trixie", components: ["stable"], archs: ["amd64"], hosts: 2, upstream: "https://deb.debian.org/debian",
          skip: "not compared: its Release says Origin: \"Docker\", not \"Debian\"" },
      ],
      checks: [
        { mirrorUri: repo, suite: "trixie", upstreamUri: "", checkedAt: hoursAgo(1), compared: 69912, outdated: 0, behind: [] },
        { mirrorUri: repo, suite: "trixie-security", upstreamUri: "", checkedAt: hoursAgo(1), compared: 2598, outdated: 1,
          behind: [{ package: "openssl", mirror: "3.5.1-1", upstream: "3.5.4-1", firstSeen: hoursAgo(31) }], behindSince: hoursAgo(31) },
      ],
    });
    renderCard();
    await waitFor(() => expect(screen.getByText("current")).toBeInTheDocument());
    expect(screen.getByText(/69,912 packages compared/)).toBeInTheDocument();
    expect(screen.getByText("1 behind")).toBeInTheDocument();
    expect(screen.getByText(/openssl 3.5.1-1 < 3.5.4-1/)).toBeInTheDocument();
    expect(screen.getByText(/Origin: "Docker"/)).toBeInTheDocument();
  });

  it("saves an upstream override for one suite", async () => {
    vi.mocked(getAptMirrors).mockResolvedValue({
      settings: { disabled: false }, running: false, checks: [],
      suites: [{ mirrorUri: repo, suite: "trixie", components: ["main"], archs: ["amd64"], hosts: 3, upstream: "https://deb.debian.org/debian" }],
    });
    vi.mocked(saveAptMirrorSettings).mockResolvedValue({ disabled: false });
    renderCard();
    const field = await screen.findByPlaceholderText("https://deb.debian.org/debian");
    fireEvent.change(field, { target: { value: "https://ftp.de.debian.org/debian" } });
    fireEvent.click(screen.getByText("Save"));
    await waitFor(() => expect(saveAptMirrorSettings).toHaveBeenCalled());
    expect(vi.mocked(saveAptMirrorSettings).mock.calls[0][0]).toEqual({
      disabled: false, upstreams: { [`${repo}|trixie`]: "https://ftp.de.debian.org/debian" } });
  });
});
