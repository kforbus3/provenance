import { api } from "./client";

// Package mirror freshness: whether the mirrors the hosts install from keep up
// with the official archive (backend package aptmirror).

export interface AptMirrorSettings {
  disabled: boolean;
  // "<mirror uri>|<suite>" -> upstream base URL; "" skips the suite.
  upstreams?: Record<string, string>;
}

export interface AptMirrorSuite {
  mirrorUri: string;
  suite: string;
  components: string[];
  archs: string[];
  hosts: number;
  upstream: string;
  upstreamOverridden?: boolean;
  skip?: string;
}

export interface AptBehind {
  package: string;
  mirror: string;
  upstream: string;
  firstSeen: string;
}

export interface AptMirrorCheck {
  mirrorUri: string;
  suite: string;
  upstreamUri: string;
  checkedAt: string;
  mirrorDate?: string;
  upstreamDate?: string;
  compared: number;
  outdated: number;
  behind: AptBehind[];
  behindSince?: string;
  error?: string;
  errorSince?: string;
}

export interface AptMirrorStatus {
  settings: AptMirrorSettings;
  suites: AptMirrorSuite[];
  checks: AptMirrorCheck[];
  running: boolean;
}

export async function getAptMirrors(): Promise<AptMirrorStatus> {
  const { data } = await api.get<AptMirrorStatus>("/api/v1/system/apt-mirrors");
  return data;
}

export async function saveAptMirrorSettings(s: AptMirrorSettings): Promise<AptMirrorSettings> {
  const { data } = await api.put<AptMirrorSettings>("/api/v1/system/apt-mirrors/settings", s);
  return data;
}

export async function checkAptMirrorsNow(): Promise<void> {
  await api.post("/api/v1/system/apt-mirrors/check");
}

export const mirrorKey = (uri: string, suite: string) => `${uri}|${suite}`;
