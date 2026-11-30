import { createFileRoute } from "@tanstack/react-router"
import { useEffect } from "react"

import { AuditPage, monthAsked } from "@/components/audit/audit"
import { ApiFailure } from "@/components/import/api-failure"
import { Button } from "@/components/ui/button"
import { ImportApiError } from "@/import/api/client"
import { useAudit } from "@/import/api/queries"

export const Route = createFileRoute("/audit")({
  validateSearch: (search: Record<string, unknown>): { month?: string } => (typeof search.month === "string" ? { month: search.month } : {}),
  component: AuditRoute,
})

function AuditRoute() {
  const { month: asked } = Route.useSearch()
  const navigate = Route.useNavigate()
  const month = monthAsked(asked, new Date())
  const query = useAudit(month)

  useEffect(() => {
    if (asked !== month) void navigate({ search: { month }, replace: true })
  }, [asked, month, navigate])

  return (
    <AuditPage
      month={month}
      audit={query.data}
      readAt={query.dataUpdatedAt}
      problem={
        query.isPending ? (
          <p role="status" className="text-muted">
            Reading the audit
          </p>
        ) : query.error instanceof ImportApiError && query.error.status === 429 ? (
          <div className="flex flex-wrap items-center gap-3">
            <p className="text-ink">Another audit is running. Try again in a moment.</p>
            <Button type="button" variant="outline" size="page" onClick={() => void query.refetch()}>
              Try again
            </Button>
          </div>
        ) : (
          <ApiFailure error={query.error} onRetry={() => void query.refetch()} />
        )
      }
    />
  )
}
