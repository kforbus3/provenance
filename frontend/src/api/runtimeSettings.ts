import { api } from "./client";

// Settings that used to be environment variables (backend package
// runtimesettings). A value saved here wins over the variable, which wins over
// the built-in default. Secrets are write-only: the server says whether one is
// set, never what it is.

export type RuntimeSettingKind =
  | "duration" | "int" | "bool" | "string" | "secret" | "url" | "intList" | "stringList" | "enum";

export type RuntimeSettingSource = "settings" | "environment" | "default";

export interface RuntimeSetting {
  key: string;
  env: string;
  group: string;
  label: string;
  help: string;
  kind: RuntimeSettingKind;
  default: string;
  min?: string;
  max?: string;
  zeroMeans?: string;
  options?: string[];
  unit?: string;
  value: string; // empty for secrets
  source: RuntimeSettingSource;
  envSet: boolean;
  envValue?: string; // never for secrets
  hasValue: boolean;
  problem?: string;
}

export async function getRuntimeSettings(): Promise<RuntimeSetting[]> {
  const { data } = await api.get<{ settings: RuntimeSetting[] }>("/api/v1/settings/runtime");
  return data.settings;
}

// changes: key -> new value, or null to go back to the environment's value or the default.
export async function saveRuntimeSettings(changes: Record<string, string | null>): Promise<RuntimeSetting[]> {
  const { data } = await api.put<{ settings: RuntimeSetting[] }>("/api/v1/settings/runtime", { changes });
  return data.settings;
}

export async function copyRuntimeSettingsFromEnvironment(): Promise<string[]> {
  const { data } = await api.post<{ copied: string[] | null }>("/api/v1/settings/runtime/copy-from-environment");
  return data.copied ?? [];
}

export function apiErrorText(e: unknown, fallback: string): string {
  return (e as { response?: { data?: { error?: string } } })?.response?.data?.error ?? fallback;
}
