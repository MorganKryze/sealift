import { HardDriveDownload, House, ScrollText, ServerCog } from "lucide-react"

import type { Crumb, Place } from "@/components/frame/frame"

// The frame draws the initials for both roles and the app build cannot reach this folder, so the definition lives there.
export { initials } from "@/components/frame/frame"

export const OFFLINE_PLACES: Place[] = [
  { to: "/", label: "Home", icon: House },
  { to: "/imports", label: "Imports", icon: HardDriveDownload },
  { to: "/audit", label: "Audit", icon: ScrollText },
]

export const OFFLINE_INSTANCE: Place = { to: "/instance", label: "Instance", icon: ServerCog }

/**
 * The breadcrumb for a path of the import side: an import's page sits under Imports, named once its record is read; the archives
 * to choose from under Home; the audit stands alone. A report sits under its import for the importer, and under Audit for any
 * other reader, named by its crossing once it is read.
 */
export function offlineCrumbs(pathname: string, importName?: string, report?: { importer: string; viewer?: string; id: string }): Crumb[] {
  if (pathname.startsWith("/reports/")) {
    if (!report) return [{ label: "Audit", to: "/audit" }, { label: "Report" }]
    if (report.viewer === report.importer) return [{ label: "Imports", to: "/imports" }, { label: importName ?? "Import", to: `/imports/${encodeURIComponent(report.id)}` }, { label: "Report" }]
    return [{ label: "Audit", to: "/audit" }, { label: importName ?? "Report" }]
  }
  if (pathname === "/instance") return [{ label: OFFLINE_INSTANCE.label }]
  if (pathname === "/import") return [{ label: "Home", to: "/" }, { label: "Import" }]
  if (pathname.startsWith("/imports/")) return [{ label: "Imports", to: "/imports" }, { label: importName ?? "Import" }]
  if (pathname === "/imports") return [{ label: "Imports" }]
  if (pathname === "/audit") return [{ label: "Audit" }]
  return [{ label: "Home" }]
}

/** The place a report sits in, the one its breadcrumb starts from; other paths fall under their own address. */
export function offlinePlace(pathname: string, crumbs: Crumb[]): string | undefined {
  return pathname.startsWith("/reports/") ? crumbs[0]?.to : undefined
}
