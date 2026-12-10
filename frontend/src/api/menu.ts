import { api } from "./client";

// The side menu's optional sections (backend package menu). The core entries are
// always shown; each optional one appears only when turned on here.

export interface MenuSection {
  key: string;
  label: string;
  group: string; // the menu heading it appears under ("" for the personal entries)
  help: string;
  shown: boolean;
}

export interface MenuSettings {
  core: string[];
  sections: MenuSection[];
}

export async function getMenuSettings(): Promise<MenuSettings> {
  const { data } = await api.get<MenuSettings>("/api/v1/settings/menu");
  return data;
}

// Only the sections named change.
export async function saveMenuSettings(sections: Record<string, boolean>): Promise<MenuSettings> {
  const { data } = await api.put<MenuSettings>("/api/v1/settings/menu", { sections });
  return data;
}
