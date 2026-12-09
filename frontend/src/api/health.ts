import { api } from "./client";

// System health: a live status report of Provenance's subsystems (admin only).

export interface HealthComponent {
  name: string;
  status: "ok" | "warn" | "error";
  detail: string;
}

export interface SystemHealth {
  overall: "ok" | "warn" | "error";
  components: HealthComponent[];
  checkedAt: string;
  version: string;
}

export async function getSystemHealth(): Promise<SystemHealth> {
  const { data } = await api.get<SystemHealth>("/api/v1/system/health");
  return data;
}

// A condition the alert evaluator is tracking (a disk filling up, a container in
// a restart loop): what it is, how bad, since when, and whether it has been
// announced on a notification channel yet.
export interface ActiveAlert {
  key: string;
  source: string;
  eventType: string;
  level: "warning" | "critical";
  title: string;
  body: string;
  hostId?: string;
  since: string;
  lastSeenAt: string;
  absentSince?: string;
  notifiedLevel: string;
  lastNotifiedAt?: string;
}

export async function getActiveAlerts(): Promise<ActiveAlert[]> {
  const { data } = await api.get<{ alerts: ActiveAlert[] }>("/api/v1/system/alerts");
  return data.alerts ?? [];
}
