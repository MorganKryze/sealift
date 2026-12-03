import { useQueryClient } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import type { ReactNode } from "react"

import type { Problem } from "@/api/projects"
import { cn } from "@/lib/utils"

interface ProblemNoticeProps {
  status: number
  problem: Problem | null
  className?: string
  children?: ReactNode
}

/**
 * Renders a Problem Details failure: every offending entry for a 400 with
 * a field-level errors list, otherwise the title and detail. The children
 * (for example a link to Settings) only show next to the title/detail form,
 * since a field-level list already explains itself.
 */
export function ProblemNotice({ status, problem, className, children }: ProblemNoticeProps) {
  const details = problem?.errors

  return (
    <div
      role="alert"
      className={cn(
        "w-full rounded-lg border border-severity-critical/40 bg-severity-critical/5 p-4 text-left text-sm text-ink",
        className,
      )}
    >
      {status === 400 && details && details.length > 0 ? (
        <ul className="space-y-1.5">
          {details.map((entry, index) => (
            <li key={index}>
              <span className="font-mono text-xs text-muted">{entry.field}</span>
              {entry.name ? <span className="font-mono text-xs text-muted"> · {entry.name}</span> : null}
              {entry.value ? <span className="font-mono text-xs text-muted"> · {entry.value}</span> : null}
              <span>: {entry.reason}</span>
            </li>
          ))}
        </ul>
      ) : (
        <>
          <p className="font-medium">{problem?.title ?? (status > 0 ? `Request failed with HTTP ${status}` : "Request failed")}</p>
          {problem?.detail ? <p className="text-muted">{problem.detail}</p> : null}
          {!problem && status > 0 ? (
            <p className="text-muted">The server answered, but no detail reached the browser, which a proxy in front of sealift can cause. The sealift container's log names the cause.</p>
          ) : null}
          {problem?.type === "tools-missing" ? <PreparationLink /> : null}
          {children}
        </>
      )}
    </div>
  )
}

// A ready answer stays cached and Home shows the preparation only on a not-ready one, so the click asks the instance again.
export function PreparationLink() {
  const queryClient = useQueryClient()
  return (
    <Link to="/" onClick={() => void queryClient.invalidateQueries({ queryKey: ["instance"] })} className="mt-1 inline-flex min-h-8 items-center font-medium text-accent underline underline-offset-2">
      Follow their preparation on Home
    </Link>
  )
}
