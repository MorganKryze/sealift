import { useQuery } from "@tanstack/react-query"
import { createRootRoute, Link, Outlet, useRouterState } from "@tanstack/react-router"
import type { ReactNode } from "react"

import { BrandProvider, DEFAULT_BRAND } from "@/components/frame/brand"
import { Frame } from "@/components/frame/frame"
import { ApiFailure } from "@/components/import/api-failure"
import { importName } from "@/components/import/import-row"
import { reportName } from "@/components/report/report"
import { useMe, type ImportReport } from "@/import/api/queries"
import type { Import } from "@/import/lib/outcome"
import { OFFLINE_INSTANCE, OFFLINE_PLACES, offlineCrumbs, offlinePlace } from "@/import/lib/places"

export const Route = createRootRoute({
  component: () => (
    <OfflineFrame>
      <Outlet />
    </OfflineFrame>
  ),
  errorComponent: ({ error, reset }) => (
    <OfflineFrame>
      <ApiFailure error={error} onRetry={reset} />
    </OfflineFrame>
  ),
  notFoundComponent: () => (
    <>
      <h1 className="text-2xl font-bold tracking-tight">Nothing here</h1>
      <p className="mt-2 text-muted">This address matches no import screen.</p>
      <Link to="/" className="mt-4 inline-flex h-8 items-center self-start text-ink underline">
        Go to Home
      </Link>
    </>
  ),
})

const decodePart = (part: string) => {
  try {
    return decodeURIComponent(part)
  } catch {
    return part
  }
}

// The import side serves no brand yet, so it shows the defaults.
function OfflineFrame({ children }: { children: ReactNode }) {
  const pathname = useRouterState({ select: (s) => s.location.pathname })
  const me = useMe()
  // The import's page reads its record; the frame only watches that read, so it fetches nothing of its own.
  const id = pathname.startsWith("/imports/") ? decodeURIComponent(pathname.slice("/imports/".length)) : ""
  const name = useQuery({ queryKey: ["imports", id], enabled: false, select: (imp: Import) => importName(imp) }).data
  // A report's crumb follows who reads it, from the report the page reads.
  const [user = "", reportId = ""] = pathname.startsWith("/reports/") ? pathname.slice("/reports/".length).split("/").map(decodePart) : []
  const report = useQuery({ queryKey: ["reports", user, reportId], enabled: false, select: (r: ImportReport) => ({ importer: r.importer, id: r.id, name: reportName(r) }) }).data
  const crumbs = pathname.startsWith("/reports/") ? offlineCrumbs(pathname, report?.name, report && { ...report, viewer: me.data?.user }) : offlineCrumbs(pathname, name)
  return (
    <BrandProvider brand={DEFAULT_BRAND}>
      <Frame side="offline" places={OFFLINE_PLACES} instance={OFFLINE_INSTANCE} user={me.data?.user} crumbs={crumbs} place={offlinePlace(pathname, crumbs)}>
        <div className="mx-auto flex w-full max-w-240 flex-1 flex-col px-5 py-8">{children}</div>
      </Frame>
    </BrandProvider>
  )
}
