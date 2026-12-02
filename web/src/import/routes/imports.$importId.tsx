import { useQuery } from "@tanstack/react-query"
import { createFileRoute, Link } from "@tanstack/react-router"
import { CircleX } from "lucide-react"

import { ApiFailure } from "@/components/import/api-failure"
import { EarlierAttempts } from "@/components/import/earlier-attempts"
import { EndState, RefusedNext } from "@/components/import/end-state"
import { ImportPageHeader } from "@/components/import/import-header"
import { AttemptProgress, attemptSteps } from "@/components/import/progress"
import { RefusedDetails } from "@/components/import/refused-panel"
import { StepBar } from "@/components/step-bar"
import { ImportApiError, importFetch, SessionEnded } from "@/import/api/client"
import { useImport, useMe, type ArchiveList } from "@/import/api/queries"
import { latestAttempt } from "@/import/lib/outcome"

export const Route = createFileRoute("/imports/$importId")({
  component: ImportRoute,
})

const back =
  "mb-5 inline-flex h-8 items-center self-start rounded-md text-sm text-accent underline outline-none focus-visible:ring-2 focus-visible:ring-accent"

function ImportRoute() {
  const { importId } = Route.useParams()
  const query = useImport(importId)
  const me = useMe()
  const imp = query.data
  const refusedNow = imp ? latestAttempt(imp).status === "ended" && latestAttempt(imp).outcome === "refused" : false
  // The home's listing, read again once the latest attempt is refused: an archive at the import's key with no import
  // of its own holds new files. It also gives each file's upload time; the page never lists the folder otherwise.
  const archives = useQuery({
    queryKey: ["archives"],
    queryFn: () => importFetch<ArchiveList>("/archives"),
    enabled: refusedNow,
    staleTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })

  if (query.isPending) {
    return (
      <div role="status" className="text-muted">
        Loading the import
      </div>
    )
  }
  if (!imp || query.error instanceof SessionEnded) {
    if (query.error instanceof ImportApiError && query.error.status === 404) {
      return (
        <>
          <h1 className="text-2xl font-bold tracking-tight">No such import</h1>
          <p className="mt-2 max-w-[62ch] text-muted">None of your imports has this id. It may belong to another user, or it was never started.</p>
          <Link to="/imports" className={`${back} mt-4`}>
            Go to imports
          </Link>
        </>
      )
    }
    return <ApiFailure error={query.error} onRetry={() => void query.refetch()} />
  }

  const attempt = latestAttempt(imp)
  // While it waits, runs, or once cancelled, the progress is the page.
  const live = attempt.status !== "ended" || attempt.outcome === "cancelled"
  const refused = attempt.status === "ended" && attempt.outcome === "refused"
  // Every package in Nexus: the end carries the page's title, the checks and the action row.
  const done = attempt.status === "ended" && attempt.outcome === "complete"
  const listed = archives.data?.archives.find((a) => a.key === imp.archive.key)
  return (
    <>
      <Link to="/imports" className={back}>
        All imports
      </Link>
      <div className="mx-auto w-full max-w-190">
        <StepBar steps={attemptSteps(attempt)} label="Import steps" />
        {query.isError ? <p className="mb-4 text-sm text-severity-critical-fg">The last refresh failed. The page is as it was.</p> : null}
        {live ? <AttemptProgress key={attempt.n} imp={imp} attempt={attempt} /> : null}
        {done ? <EndState imp={imp} /> : null}
      </div>
      {live || done ? null : (
        <>
          <ImportPageHeader imp={imp} />
          {refused ? (
            <section aria-labelledby="refused-heading" className="mt-6 max-w-190 rounded-xl border border-bad-line p-5">
              <h2 id="refused-heading" className="mb-4 inline-flex items-center gap-2 text-lg font-semibold text-bad">
                <CircleX aria-hidden="true" className="size-5" />
                Refused
              </h2>
              <RefusedDetails imp={imp} archive={listed} trusted={me.data?.publicKeySha256 ?? attempt.report.publicKeySha256 ?? ""} />
              <RefusedNext imp={imp} listed={listed} />
            </section>
          ) : (
            <>
              <EndState imp={imp} />
            </>
          )}
        </>
      )}
      {done ? null : (
        <div className="mt-8">
          <EarlierAttempts attempts={imp.attempts.filter((a) => a.n !== attempt.n)} />
        </div>
      )}
    </>
  )
}
