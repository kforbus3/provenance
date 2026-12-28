import { api } from "./client";

// What security tools running on the hosts found: suspicious files, honeypot hits
// (backend package detections).

export type DetectionState = "open" | "acknowledged" | "resolved" | "ignored";
export type DetectionSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface Detection {
  id: string;
  hostId: string;
  hostname: string;
  source: string;
  severity: DetectionSeverity;
  title: string;
  subject: string;
  detail: string;
  attrs: Record<string, string> | null;
  occurrences: number;
  firstSeen: string;
  lastSeen: string;
  state: DetectionState;
  clearedAt?: string;
  note: string;
  stateBy: string;
  stateAt: string;
}

export interface DetectionReporter {
  hostId: string;
  hostname: string;
  source: string;
  generatedAt: string;
  collectedAt: string;
  // The tool has not reported for longer than it said it would.
  stale: boolean;
  error?: string;
  stats: Record<string, string> | null;
  open: number;
}

export interface DetectionSummary {
  counts: Record<DetectionState, number>;
  reporters: DetectionReporter[];
}

export async function listDetections(state: DetectionState | ""): Promise<Detection[]> {
  const { data } = await api.get<{ detections: Detection[] }>("/api/v1/detections", { params: state ? { state } : {} });
  return data.detections ?? [];
}

export async function detectionSummary(): Promise<DetectionSummary> {
  const { data } = await api.get<DetectionSummary>("/api/v1/detections/summary");
  return data;
}

export async function setDetectionState(ids: string[], state: DetectionState, note: string): Promise<number> {
  const { data } = await api.post<{ updated: number }>("/api/v1/detections/state", { ids, state, note });
  return data.updated;
}

export function sourceLabel(source: string): string {
  return source === "filescan" ? "File scan" : source === "honeypot" ? "Honeypot" : source;
}

export function matchesDetection(d: Detection, text: string): boolean {
  const t = text.trim().toLowerCase();
  if (!t) return true;
  return [d.hostname, d.title, d.subject, d.detail, d.note, sourceLabel(d.source), ...Object.values(d.attrs ?? {})]
    .some((v) => v.toLowerCase().includes(t));
}
