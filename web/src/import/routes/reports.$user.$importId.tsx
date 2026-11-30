import { createFileRoute } from "@tanstack/react-router"

import { ApiFailure } from "@/components/import/api-failure"
import { Report } from "@/components/report/report"
import { ImportApiError, SessionEnded } from "@/import/api/client"
import { useMe, useReport } from "@/import/api/queries"

export const Route = createFileRoute("/reports/$user/$importId")({
  component: ReportRoute,
})

function ReportRoute() {
  const { user, importId } = Route.useParams()
  const query = useReport(user, importId)
  const me = useMe()

  if (query.isPending) {
    return (
      <div role="status" className="text-muted">
        Loading the report
      </div>
    )
  }
  if (!query.data || query.error instanceof SessionEnded) {
    if (query.error instanceof ImportApiError && query.error.status === 404) {
      return (
        <>
          <h1 className="text-2xl font-bold tracking-tight">No import has this address</h1>
          <p className="mt-2 max-w-[62ch] text-muted [overflow-wrap:anywhere]">{`No import is recorded as ${importId}.`}</p>
        </>
      )
    }
    return <ApiFailure error={query.error} onRetry={() => void query.refetch()} />
  }
  return <Report report={query.data} viewer={me.data?.user} />
}
