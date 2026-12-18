import { describe, expect, it } from "vitest";
import {
  exposureLabel, exposureMatches, listeningNotReachable, netSevColor,
  type ExposureFilter, type ExposureHost, type NetScan,
} from "./netscan";

function scan(p: Partial<NetScan>): NetScan {
  return {
    id: "x", runId: "r", hostId: "h", target: "10.0.0.5", path: "lan", requester: "t", scheduled: false,
    status: "completed", openPorts: 0, total: 0, critical: 0, high: 0, medium: 0, low: 0, unexpected: 0,
    listenersKnown: true, durationSec: 0, createdAt: "", ...p,
  };
}

describe("listeningNotReachable", () => {
  it("lists exposed listeners no path reached, once each", () => {
    const lan = scan({
      id: "lan",
      listeners: [
        { proto: "tcp", address: "0.0.0.0", port: 22, exposed: true, process: "sshd" },
        { proto: "tcp", address: "0.0.0.0", port: 5432, exposed: true, process: "postgres" },
        { proto: "tcp", address: "::", port: 5432, exposed: true, process: "postgres" },
        { proto: "tcp", address: "127.0.0.1", port: 6379, exposed: false, process: "redis" },
      ],
      services: [{ port: 22, proto: "tcp", tls: false, unexpected: false }],
    });
    const ov = scan({ id: "ov", path: "overlay", services: [{ port: 443, proto: "tcp", tls: true, unexpected: false }] });
    const got = listeningNotReachable(lan, [lan, ov]).map((l) => `${l.proto}/${l.port}`);
    expect(got).toEqual(["tcp/5432"]);
  });

  it("is empty when the listener list was never collected", () => {
    expect(listeningNotReachable(scan({ listenersKnown: false }), [])).toEqual([]);
  });

  // An unreachable path reached nothing, but it must not make every listener look
  // firewalled either: only completed scans count as having looked.
  it("ignores services of scans that did not complete", () => {
    const s = scan({
      listeners: [{ proto: "tcp", address: "0.0.0.0", port: 22, exposed: true }],
      services: [],
    });
    const failed = scan({ id: "f", status: "unreachable", services: [{ port: 22, proto: "tcp", tls: false, unexpected: false }] });
    expect(listeningNotReachable(s, [s, failed]).map((l) => l.port)).toEqual([22]);
  });
});

describe("netSevColor", () => {
  it("maps severities", () => {
    expect(netSevColor("critical")).toBe("error");
    expect(netSevColor("medium")).toBe("warning");
    expect(netSevColor(undefined)).toBe("default");
  });
});

function device(over: Partial<ExposureHost> = {}): ExposureHost {
  return {
    key: "host:1", hostId: "1", hostname: "coreswitch", addresses: ["10.10.0.111"], paths: ["lan", "range"],
    status: "completed", openPorts: 2, total: 1, critical: 0, high: 0, medium: 0, low: 1, unexpected: 0,
    lastScanned: "2026-12-05T22:00:00Z", listenersKnown: false, listeningNotReachable: [], sources: [],
    ports: [
      { port: 22, proto: "tcp", service: "ssh", product: "OpenSSH", tls: false, unexpected: false, seenOn: [], findings: 1 },
      { port: 8291, proto: "tcp", service: "winbox", tls: false, unexpected: false, seenOn: [], findings: 0, process: "routeros" },
    ],
    findings: [],
    ...over,
  };
}

const all: ExposureFilter = { path: "all", unexpectedOnly: false, findingsOnly: false, q: "" };

describe("exposureMatches", () => {
  it("matches a device by any of its sources' paths", () => {
    expect(exposureMatches(device(), { ...all, path: "range" })).toBe(true);
    expect(exposureMatches(device(), { ...all, path: "lan" })).toBe(true);
    expect(exposureMatches(device(), { ...all, path: "overlay" })).toBe(false);
  });

  it("filters on unexpected ports and findings at the device level", () => {
    expect(exposureMatches(device(), { ...all, unexpectedOnly: true })).toBe(false);
    expect(exposureMatches(device({ unexpected: 1 }), { ...all, unexpectedOnly: true })).toBe(true);
    expect(exposureMatches(device({ total: 0 }), { ...all, findingsOnly: true })).toBe(false);
  });

  it("finds a device by name, any address, or anything about one of its ports", () => {
    for (const q of ["coreSWITCH", "10.10.0.111", "8291", "22/tcp", "winbox", "openssh", "routeros"]) {
      expect(exposureMatches(device(), { ...all, q }), q).toBe(true);
    }
    expect(exposureMatches(device({ addresses: ["10.10.0.111", "10.100.0.4"] }), { ...all, q: "10.100" })).toBe(true);
    expect(exposureMatches(device(), { ...all, q: "nginx" })).toBe(false);
  });

  it("matches a bare port number exactly, not as a substring of another port", () => {
    expect(exposureMatches(device(), { ...all, q: "29" })).toBe(false);
    expect(exposureMatches(device(), { ...all, q: "829" })).toBe(false);
  });
});

describe("exposureLabel", () => {
  it("uses the host name, else the first address", () => {
    expect(exposureLabel(device())).toBe("coreswitch");
    expect(exposureLabel(device({ hostname: undefined, addresses: ["10.10.0.5"] }))).toBe("10.10.0.5");
  });
});
