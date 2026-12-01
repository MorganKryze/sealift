import { Link } from "@tanstack/react-router"
import { ChevronRight } from "lucide-react"

import { Progress } from "@/components/ui/progress"
import { archiveName, counts, latestAttempt, type Attempt, type Import } from "@/import/lib/outcome"
import { formatWhen } from "@/lib/utils"

import { crossingLabel, folderLabel } from "./archive-row"
import { OutcomeBadge } from "./outcome-badge"

const clamp = "line-clamp-2 [overflow-wrap:anywhere]"

function plural(n: number, one: string, many: string) {
  return `${n} ${n === 1 ? one : many}`
}

/** The import's name on the list and in its page's breadcrumb: its signed crossing, else its folder. */
export function importName(imp: Import): string {
  const project = latestAttempt(imp).report.crossing?.project
  return project ? crossingLabel(project, imp.createdAt, [imp.createdAt]) : folderLabel(imp.archive.key)
}

/** One import of the list: a single link to the import, named by its signed crossing as on the home, with what its latest attempt did. */
export function ImportRow({ imp }: { imp: Import }) {
  const attempt = latestAttempt(imp)
  const { file } = archiveName(imp.archive.key)
  const project = attempt.report.crossing?.project
  const name = importName(imp)
  const path = imp.archive.key.slice(0, imp.archive.key.length - file.length)
  return (
    <li className="border-t border-line first:border-t-0">
      <Link
        to="/imports/$importId"
        params={{ importId: imp.id }}
        className="grid min-h-18 grid-cols-[minmax(0,1fr)_16px] items-center gap-x-5 gap-y-3 sm:grid-cols-[minmax(0,1fr)_128px_288px_16px] sm:gap-5 px-5 py-4 text-ink outline-none hover:bg-card focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent"
      >
        <div className="min-w-0">
          <p data-row-name="" className={project ? `font-semibold ${clamp}` : `font-mono text-[13px] font-medium ${clamp}`}>
            {name}
          </p>
          <p className="mt-1 flex min-w-0 gap-2 text-xs text-muted">
            <span className={`min-w-0 font-mono text-[11.5px] ${clamp}`}>{path}</span>
            <time dateTime={imp.createdAt} className="flex-none whitespace-nowrap before:mr-2 before:content-['·']">
              {formatWhen(imp.createdAt)}
            </time>
          </p>
        </div>
        <div className="max-sm:col-span-full">
          <OutcomeBadge outcome={imp.outcome} />
          <p className="mt-1 text-xs text-muted">Attempt {attempt.n}</p>
        </div>
        <div className="min-w-0 max-sm:col-span-full">
          <Summary imp={imp} attempt={attempt} file={file} />
        </div>
        <ChevronRight aria-hidden className="size-4 text-muted max-sm:col-start-2 max-sm:row-start-1" />
      </Link>
    </li>
  )
}

export function Figures({ attempt }: { attempt: Attempt }) {
  const c = counts(attempt)
  return (
    <div className="flex gap-3.5 whitespace-nowrap text-[13px]">
      <span>
        <b className="font-mono font-semibold">{c.published}</b> published
      </span>
      <span>
        <b className="font-mono font-semibold">{c.present}</b> present
      </span>
      <span className={c.failed > 0 ? "font-semibold text-severity-critical-fg" : undefined}>
        <b className="font-mono font-semibold">{c.failed}</b> failed
      </span>
    </div>
  )
}

function Summary({ imp, attempt, file }: { imp: Import; attempt: Attempt; file: string }) {
  const c = counts(attempt)
  const missing = c.failed + c.notFinished + c.pending
  const reason = attempt.report.reason || "Reason not recorded"
  switch (imp.outcome) {
    case "queued":
      return (
        <div>
          <p className="text-[13px] font-medium">Waiting its turn</p>
          <p className="mt-1 text-xs text-muted">One import runs at a time for every user of the service, in the order they were started.</p>
        </div>
      )
    case "running":
      return (
        <div>
          {c.total > 0 ? (
            <>
              <Progress key={attempt.n} value={(c.done / c.total) * 100} label={`Progress of ${file}`} />
              <p className="mt-1.5 text-xs text-muted">{`${c.done} of ${c.total} packages`}</p>
            </>
          ) : (
            <p className="text-xs text-muted">Reading the manifest</p>
          )}
        </div>
      )
    case "refused":
      return (
        <div>
          <p className={`text-[13px] ${clamp}`}>{reason}</p>
          <p className="mt-1 text-xs text-muted">This attempt published nothing. Start a new import from Archives.</p>
        </div>
      )
    case "incomplete":
    case "interrupted":
      return (
        <div>
          <Figures attempt={attempt} />
          <p className={`mt-1 text-xs text-muted ${clamp}`}>
            {missing === 0
              ? reason
              : imp.outcome === "interrupted"
                ? `${plural(missing, "package", "packages")} not in Nexus. The service stopped before the attempt ended. Open the import to retry.`
                : `${plural(missing, "package", "packages")} not in Nexus. Open the import to retry.`}
          </p>
        </div>
      )
    default:
      return <Figures attempt={attempt} />
  }
}
