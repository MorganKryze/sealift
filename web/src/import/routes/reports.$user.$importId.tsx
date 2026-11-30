import { createFileRoute } from "@tanstack/react-router"

import { ApiFailure } from "@/components/import/api-failure"
import { Report } from "@/components/report/report"
import { ReportNotFound } from "@/components/report/report-states"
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
      return <ReportNotFound address={`/reports/${user}/${importId}`} />
    }
    return <ApiFailure error={query.error} onRetry={() => void query.refetch()} />
  }
  return <Report report={query.data} viewer={me.data?.user} />
}
