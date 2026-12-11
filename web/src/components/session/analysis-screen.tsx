import { useMutation, useQuery } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import { ArrowLeft, ArrowRight, FileUp, LoaderCircle, PackageMinus, RotateCcw } from "lucide-react"
import { useEffect, useRef, useState, type ReactNode } from "react"

import { ApiError } from "@/api/client"
import { cancelAnalysis, listProjects, queueAnalysis, type Analysis, type Missing, type Project, type ProjectSummary } from "@/api/projects"
import { FailureBlock, type FailureCause } from "@/components/failure-block"
import { CancelRow, JobProgress, type CancelWords } from "@/components/job-progress"
import { ProblemNotice } from "@/components/problem-notice"
import { StepBar, type StepId } from "@/components/step-bar"
import { Button } from "@/components/ui/button"
import { useJobEvents } from "@/hooks/use-job-events"
import { about, currentStep, elapsed, estimateOf, timeLeft, type AnalysisEventsState } from "@/lib/analysisEvents"
import { crossingName } from "@/lib/crossings"
import { pythonNeed } from "@/lib/pipReview"
import { sessionSteps } from "@/lib/sessionSteps"
import { JOB_POLL_INTERVAL_MS } from "@/lib/utils"

interface AnalysisScreenProps {
  projectId: string
  project: Project
  analysis: Analysis
  /** Refetches the project so the route sees the next analysis or its result. */
  /** Called when the project changed; with the analysis a retry queued. */
  onChanged: (queued?: Analysis) => void
  onNavigateStep: (step: StepId) => void
}

// What each step of internal/jobs' analysis does while it runs, by the name its step event carries.
const DOING: Record<string, string> = {
  validate: "Checking the package.json",
  "prepare-tools": "Preparing pnpm and Trivy",
  "resolve-project": "Resolving the project",
  "scan-project": "Scanning the project",
  "list-candidates": "Listing newer versions",
  "resolve-candidates": "Trying newer versions",
  "scan-candidates": "Scanning the newer versions",
  "read-signals": "Reading the supply-chain signals",
  rank: "Ranking the versions",
  "check-combined": "Checking the proposal as one install",
}

// The same for a pip analysis, whose steps internal/jobs names in this run order.
const PIP_DOING: Record<string, string> = {
  validate: "Reading the requirements files",
  "prepare-tools": "Preparing uv and the CVE database",
  "check-pins": "Checking a wheel for each pin",
  resolve: "Resolving the set",
  "choose-wheels": "Choosing a wheel per package",
  scan: "Scanning for known CVEs",
  "list-candidates": "Listing newer versions",
  "resolve-candidates": "Trying newer versions",
  "scan-candidates": "Scanning the newer versions",
  rank: "Ranking the versions",
  "resolve-proposal": "Resolving the proposal as one set",
  "read-signals": "Reading the supply-chain signals",
}
const PIP_ORDER = Object.keys(PIP_DOING)
// An add ranks nothing, so its signals follow the scan.
const PIP_RANKING = ["list-candidates", "resolve-candidates", "scan-candidates", "rank", "resolve-proposal"]
const PIP_ADD_ORDER = PIP_ORDER.filter((step) => !PIP_RANKING.includes(step))
// What a pip step's progress counts; a step not named here says what it does instead.
const PIP_COUNTS: Record<string, string> = {
  "check-pins": "index pages read",
  "choose-wheels": "index pages read",
  "list-candidates": "index pages read",
  "resolve-candidates": "newer versions tried",
}

const doing = (step: string | undefined, pip = false) => (step ? ((pip ? PIP_DOING : DOING)[step] ?? `Running ${step}`) : "Finishing the analysis")

/**
 * The pip step running now: a step reports itself when it ends, so the one running is the next one, or a
 * later one whose progress already came, as when an update with no ranked pin skips the ranking.
 */
function pipStep(state: AnalysisEventsState, add: boolean): string | undefined {
  const order = add ? PIP_ADD_ORDER : PIP_ORDER
  const last = state.steps.at(-1)
  if (last && last.state !== "done") return last.name
  const next = last ? order.indexOf(last.name) + 1 : 0
  const reported = order.slice(next).reverse().find((step) => state.progressByStep[step] !== undefined)
  return reported ?? order[next]
}

/** What the index says of a version with no wheel for the target, by the kind the analysis records. */
export const PUBLISHES: Record<string, string> = {
  "source-only": "Publishes a source distribution only.",
  "other-platforms": "Publishes wheels for other platforms only.",
  "no-files": "Publishes no file for this version.",
  "hash-mismatch": "Its --hash options list no wheel this target installs.",
}

/** What the index says of a blocked version, as a sentence; a wheel its Requires-Python refuses names the Python it needs. */
export function publishes(blocking: { kind: string; requiresPython?: string }, python?: string): string {
  if (blocking.kind === "requires-python") return `Needs ${pythonNeed(blocking.requiresPython, python)}.`
  return PUBLISHES[blocking.kind] ?? "Publishes no wheel for the target."
}

// internal/jobs words a validate failure "<n> problems in the requirements files: <place>: <line>: <reason>; ...",
// each place "<file> line <n>" or "<file>" alone, and ends a long list with "the log lists the rest".
function requirementsProblems(message: string): FailureCause | undefined {
  const head = message.match(/^(\d+) (problems?) in the requirements files: ([\s\S]*)$/)
  if (!head) return undefined
  const items = head[3]
    .split("; ")
    .filter((part) => part !== "the log lists the rest")
    .map((part) => {
      // A reason may hold ": " itself, so the place and the line as written are read from the left.
      const place = part.match(/^(.+? line \d+|[^:]+): ([\s\S]*)$/)
      if (!place) return { name: part, value: "" }
      const text = place[2].match(/^([^\s:]+|[^:]*[=<>~@][^:]*): ([\s\S]+)$/)
      return text ? { name: `${place[1]}: ${text[1]}`, value: text[2] } : { name: place[1], value: place[2] }
    })
  return {
    title: `${head[1]} ${head[2]} in the requirements files`,
    items,
    diagnosis: "A retry gives the same answer: the lines come from your requirements files.",
  }
}

type Cause = FailureCause & { action: "retry" | "replace" | "start-again" | "without"; without?: string[] }

const dependencies = (n: number) => `${n.toLocaleString("en-US")} ${n === 1 ? "dependency" : "dependencies"}`

/**
 * The dependencies the registry or index answered it does not hold. The server decides whether an
 * analysis without them may be asked; the page reads that offer and the bounds it was given, and only
 * words them.
 */
function missingCause(missing: Missing, pip: boolean): Cause | undefined {
  const listed = missing.dependencies
  if (listed.length === 0) return undefined
  const host = listed[0].registry
  const count = Math.max(missing.count, listed.length)
  const items = listed.map((d) => ({ name: d.name, value: d.version }))
  const chip = { count: dependencies(count), items }
  const files = pip ? "your requirements files name" : "your package.json names"
  const direct = listed.filter((d) => d.direct)
  if (missing.offered && direct.length > 0) {
    const one = direct.length === 1
    return {
      title: count === 1 ? `A dependency is not on ${host}` : `${dependencies(count)} are not on ${host}`,
      ...chip,
      diagnosis: `sealift asked ${host}; a retry gives the same answer. Replace ${pip ? "the files" : "package.json"} with ${one ? "a version" : "versions"} ${host} holds, or analyse without ${one ? "it" : "them"}: the archive will not carry ${one ? "it" : "them"}.`,
      action: "without",
      without: direct.map((d) => d.name),
    }
  }
  if (direct.length > 0 && (count > 10 || count * 2 >= missing.direct)) {
    return {
      title: `${COUNT.format(count)} of ${COUNT.format(missing.direct)} dependencies are not on ${host}`,
      ...chip,
      diagnosis: `So many at once means the deployment may read another registry than expected. sealift asked ${host}; your administrators can check the address it reads, then Retry.`,
      action: "retry",
    }
  }
  const asked = listed.find((d) => !d.direct)?.askedBy
  return {
    title: count === 1 ? `A dependency is not on ${host}` : `${dependencies(count)} are not on ${host}`,
    ...chip,
    diagnosis:
      direct.length > 0
        ? `sealift asked ${host}; a retry gives the same answer. Replace ${pip ? "the files" : "package.json"} with a version ${host} holds.`
        : `${asked ? `${asked} asks for it. ` : ""}${host} holds every dependency ${files}, so a dependency of one asks for this version. A retry gives the same answer.`,
    action: "replace",
  }
}

/** The pip causes: problems in the files, a package with no wheel, no answer from the index, else the sentence. */
function pipCause(analysis: Pick<Analysis, "failure" | "pipResult">, message: string, step: string): Cause {
  const missing = analysis.failure?.missing ? missingCause(analysis.failure.missing, true) : undefined
  if (missing) return missing
  if (analysis.failure?.step === "validate") {
    const problems = requirementsProblems(message)
    if (problems) return { ...problems, action: "replace" }
  }
  const blocking = analysis.pipResult?.blocking ?? []
  if (blocking.length > 0) {
    return {
      title: blocking.length === 1 ? "A package has no wheel for the target" : `${blocking.length.toLocaleString("en-US")} packages have no wheel for the target`,
      count: `${blocking.length.toLocaleString("en-US")} ${blocking.length === 1 ? "package" : "packages"}`,
      items: blocking.map((b) => ({ name: b.name, value: b.version })),
      diagnosis: `${blocking.map((b) => `${b.name} ${publishes(b, analysis.pipResult?.target.python).replace(/^[NP]/, (c) => c.toLowerCase())}`).join(" ")} A retry gives the same answer: the version comes from your requirements files.`,
      action: "replace",
    }
  }
  if (/database/i.test(message)) {
    return { title: "The vulnerability database did not download", diagnosis: `The scan needs it, so the analysis stopped while ${step}. Your requirements files are not the cause.`, action: "retry" }
  }
  if (NO_ANSWER.test(message)) {
    return {
      title: `No answer from ${hostIn(message) ?? "the index"}`,
      diagnosis: `The fetch timed out or was refused while ${step}. Your requirements files passed their checks, so the files are not the cause.`,
      action: "retry",
    }
  }
  return { title: message.split("\n")[0], diagnosis: `It stopped while ${step}. The log has the whole message.`, action: "retry" }
}
const lower = (words: string) => words.charAt(0).toLowerCase() + words.slice(1)

const COUNT = new Intl.NumberFormat("en-GB")
const figure = (n: number) => <span className="figure text-ink">{COUNT.format(n)}</span>

/** "212 of 486 newer versions tried", the figures in weight 600. */
function triedOf(state: AnalysisEventsState, step: string, what: string): ReactNode {
  const progress = state.progressByStep[step]
  if (!progress) return undefined
  return (
    <>
      {figure(progress.done)} of {figure(progress.total)} {what}
    </>
  )
}

/**
 * The cause of a stopped analysis as one sentence. An analysis run before causes were recorded has a
 * failure with an empty message; it still names its step, so the sentence says where it stopped.
 */
export function failureMessage(analysis: Pick<Analysis, "state" | "failure">, pip = false): string {
  if (analysis.state === "cancelled") return "You cancelled this analysis."
  const cause = analysis.failure?.message?.trim()
  if (cause) return cause
  if (analysis.failure) return `It stopped while ${lower(doing(analysis.failure.step, pip))}. The version that ran it did not record why; the log has what it wrote.`
  return "The server restarted while it ran."
}

export const NO_ANSWER = /ETIMEDOUT|ESOCKETTIMEDOUT|ERR_SOCKET_TIMEOUT|ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|ERR_PNPM_META_FETCH_FAIL|timed out|timeout|connection refused|no such host|deadline exceeded/i

// The host a failed fetch names: the first URL's, else the one a name lookup failed on.
export function hostIn(message: string): string | undefined {
  return message.match(/https?:\/\/([^/\s:@]+)/)?.[1] ?? message.match(/lookup ([^\s:]+)/)?.[1]
}

/** A stopped export's cause on one line: a fetch that got no answer by its host, any other cause its first line. */
export function exportCause(message: string): string {
  const cause = message.trim()
  return NO_ANSWER.test(cause) ? `No answer from ${hostIn(cause) ?? "the registry"}` : cause.split("\n")[0] || "The cause was not recorded"
}

/**
 * What stopped an analysis, in words, and the one action that clears it: a version the registry lacks
 * needs a new package.json or, when the server offers it, an analysis without it; a fetch with no
 * answer or anything else a retry, a cancel or a restart a new start. An unmapped cause reads as the
 * tool wrote it, shortened to its first line.
 */
export function analysisCause(analysis: Pick<Analysis, "state" | "failure" | "pipResult">, ecosystem: Project["ecosystem"] = "npm"): Cause {
  const pip = ecosystem === "pip"
  const kept = pip ? "Your requirements files are kept." : "Your package.json is kept."
  if (analysis.state === "cancelled") return { title: "You cancelled this analysis", diagnosis: kept, action: "start-again" }
  const failure = analysis.failure
  if (!failure) return { title: "The server restarted while it ran", diagnosis: kept, action: "start-again" }
  const message = failure.message?.trim() ?? ""
  const step = lower(doing(failure.step, pip))
  if (!message) return { title: "The cause was not recorded", diagnosis: failureMessage(analysis, pip), action: "retry" }
  if (pip) return pipCause(analysis, message, step)
  const missing = failure.missing ? missingCause(failure.missing, false) : undefined
  if (missing) return missing
  if (message.includes("ERR_PNPM_NO_MATCHING_VERSION")) {
    const pinned = message.match(/No matching version found for ((?:@[^\s/@]+\/)?[^\s@]+)@([^\s:,]+)/)
    return {
      title: "A pinned version is not on npm",
      ...(pinned ? { count: "1 package", items: [{ name: pinned[1], value: pinned[2] }] } : {}),
      diagnosis: "A retry gives the same answer: the version comes from your package.json.",
      action: "replace",
    }
  }
  if (/database/i.test(message)) {
    return { title: "The vulnerability database did not download", diagnosis: `The scan needs it, so the analysis stopped while ${step}. Your package.json is not the cause.`, action: "retry" }
  }
  if (NO_ANSWER.test(message)) {
    return {
      title: `No answer from ${hostIn(message) ?? "the registry"}`,
      diagnosis: `The fetch timed out or was refused while ${step}. Your package.json passed its checks, so the file is not the cause.`,
      action: "retry",
    }
  }
  return { title: message.split("\n")[0], diagnosis: `It stopped while ${step}. The log has the whole message.`, action: "retry" }
}

/** The job that runs now, from the projects list: its crossing's name, its store id and what it is. */
function runningNow(projects: ProjectSummary[], ownId: string) {
  for (const project of projects) {
    const analysis = project.lastAnalysis
    const name = analysis ? crossingName(project.name, analysis, [analysis]) : project.name
    if (analysis?.state === "running" && analysis.id !== ownId) return { projectId: project.id, name, storeId: analysis.id, kind: "analysis" as const }
    if (project.lastExport?.state === "running") return { projectId: project.id, name, storeId: project.lastExport.id, kind: "export" as const }
  }
  return undefined
}

// The queue's order is in no answer: a job queued before this one, by its creation time, means more than one wait.
function waitsBehind(projects: ProjectSummary[], analysis: Analysis): boolean {
  const queuedAt = new Date(analysis.createdAt).getTime()
  const before = (job?: { id: string; state: string; createdAt: string }) =>
    job?.state === "queued" && job.id !== analysis.id && new Date(job.createdAt).getTime() < queuedAt
  return projects.some((project) => before(project.lastAnalysis) || before(project.lastExport))
}

function QueuedAnalysis({ analysis, cancel }: { analysis: Analysis; cancel: CancelWords }) {
  const projectsQuery = useQuery({ queryKey: ["projects"], queryFn: () => listProjects(), refetchInterval: JOB_POLL_INTERVAL_MS })
  const projects = projectsQuery.data ?? []
  const running = runningNow(projects, analysis.id)
  const runEvents = useJobEvents(running?.storeId ?? "", Boolean(running), () => void projectsQuery.refetch())
  const estimate = running ? estimateOf(runEvents) : undefined
  const title = estimate !== undefined && !waitsBehind(projects, analysis) ? `Starts in ${about(estimate)}` : "Waits for the running job"
  const counted = running?.kind === "export" ? triedOf(runEvents, "download", "packages downloaded") : triedOf(runEvents, "resolve-candidates", "newer versions tried")

  return (
    <div>
      <h1 aria-live="polite" className="text-[34px] leading-tight font-bold tracking-tight text-ink">
        {title}
      </h1>
      <p className="mt-1.5 text-[15px] text-muted">One job runs at a time.</p>
      {running ? (
        <>
          <p className="mt-6 mb-2 text-xs font-semibold text-muted">Running now</p>
          <ul>
            <li className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-xl border border-rule px-3.5 py-3">
              <span className="tinted-info grid size-8 flex-none place-items-center">
                <LoaderCircle aria-hidden="true" className="size-4 text-info" />
              </span>
              <div className="min-w-0 flex-1">
                <span className="block font-semibold text-ink [overflow-wrap:anywhere]">{running.name}</span>
                <div className="flex flex-wrap items-center gap-x-2">
                  <span className="tinted-info rounded-full px-2 text-xs leading-5 font-semibold text-info">{running.kind === "export" ? "Sealing" : "Analysing"}</span>
                  {counted ? <p className="text-[13px] text-muted">{counted}</p> : null}
                </div>
              </div>
              <Button asChild variant="outline">
                <Link to="/crossings/$projectId" params={{ projectId: running.projectId }} aria-label={`Open ${running.name}`}>
                  Open
                </Link>
              </Button>
            </li>
          </ul>
        </>
      ) : null}
      <CancelRow note="Keeps its place if you leave this page" cancel={cancel} />
    </div>
  )
}

/**
 * The Analyse step: a queued analysis says when it starts, a running one its time left, what it counts
 * and its live log, a stopped one its cause in words with the action that clears it. An analysis that
 * ends done while the page is open opens its Review.
 */
// Start again swaps the whole state, so its button goes and the focus would fall to the page: the new
// state's heading takes it. Module-wide, since the crossing may mount a new screen for the new analysis.
let headingAfterRestart = false

export function AnalysisScreen({ projectId, project, analysis, onChanged, onNavigateStep }: AnalysisScreenProps) {
  const [cancelError, setCancelError] = useState<ApiError | null>(null)
  const queued = analysis.state === "queued"
  const running = analysis.state === "running"
  const live = queued || running
  const events = useJobEvents(analysis.id, live, onChanged)
  const steps = sessionSteps({ project, analysis, current: "analysis", onNavigate: onNavigateStep })
  const pip = project.ecosystem === "pip"
  const files = pip ? "Your requirements files are kept." : "Your package.json is kept."

  // Only an analysis seen running here opens its Review on its own; one that ended before stays readable.
  const sawLive = useRef(live)
  const opened = useRef(false)
  useEffect(() => {
    if (live) sawLive.current = true
    else if (analysis.state === "done" && sawLive.current && !opened.current) {
      opened.current = true
      onNavigateStep("review")
    }
  }, [live, analysis.state, onNavigateStep])

  const restart = useMutation({ mutationFn: (without?: string[]) => (without ? queueAnalysis(projectId, analysis.id, without) : queueAnalysis(projectId, analysis.id)), onSuccess: (queued) => {
      headingAfterRestart = true
      onChanged(queued)
    } })
  const restartError = restart.error instanceof ApiError ? restart.error : null

  async function cancelRun() {
    setCancelError(null)
    try {
      await cancelAnalysis(projectId, analysis.id)
      onChanged()
    } catch (error) {
      setCancelError(error instanceof ApiError ? error : null)
      throw error
    }
  }

  const cancel = (words: Pick<CancelWords, "lost" | "keep">): CancelWords => ({ label: "Cancel", confirm: "Cancel analysis", onConfirm: cancelRun, ...words })

  const ranFor = events.steps.reduce((sum, step) => sum + (step.durationMs ?? 0), 0)
  // A cause whose own words say the files are kept leaves them out of the line above it.
  const keptLine = (withFiles: boolean) =>
    ranFor > 0 ? (
      <>
        After <span className="figure text-ink">{elapsed(ranFor)}</span>.{withFiles ? ` ${files}` : null}
      </>
    ) : withFiles ? (
      files
    ) : undefined
  const kept = keptLine(true)

  const replace = (primary: boolean) => (
    <Button asChild size="page" variant={primary ? "default" : "outline"}>
      {analysis.add ? (
        // An add goes back to its Check with its rows, in the way it was made.
        <Link to="/add" search={{ from: analysis.id, ...(analysis.add.alone ? {} : { project: project.id }) }}>
          <ArrowLeft aria-hidden="true" />
          Back to Check
        </Link>
      ) : pip ? (
        // A pip crossing continues under the project's name, so Update opens titled with it.
        <Link to="/update" search={{ from: project.id }}>
          <FileUp aria-hidden="true" />
          Replace files
        </Link>
      ) : (
        <Link to="/update">
          <FileUp aria-hidden="true" />
          Replace package.json
        </Link>
      )}
    </Button>
  )
  const again = (label: string, without?: string[]) => (
    <Button
      type="button"
      size="page"
      aria-busy={restart.isPending ? true : undefined}
      onClick={() => {
        if (!restart.isPending) restart.mutate(without)
      }}
    >
      {restart.isPending ? (
        <LoaderCircle aria-hidden="true" className="motion-safe:animate-spin" />
      ) : without ? (
        <PackageMinus aria-hidden="true" />
      ) : (
        <RotateCcw aria-hidden="true" />
      )}
      {restart.isPending ? "Starting" : label}
    </Button>
  )

  let body: ReactNode
  if (queued) {
    body = <QueuedAnalysis analysis={analysis} cancel={cancel({ lost: `It leaves the queue. ${files}`, keep: "Keep its place" })} />
  } else if (running && pip) {
    // No estimate for pip: the step in words, and what its progress counts where it counts one.
    const step = pipStep(events, analysis.add !== undefined)
    const pages = step ? events.progressByStep[step] : undefined
    body = (
      <JobProgress
        title={doing(step, true)}
        counted={(step && PIP_COUNTS[step] && triedOf(events, step, PIP_COUNTS[step])) || doing(step, true)}
        progress={pages ? { done: pages.done, total: pages.total } : undefined}
        estimating={!pages}
        log={events.log}
        logCount={events.logCount}
        live
        note="Keeps running if you leave this page"
        cancel={cancel({ lost: `The work so far stops here. ${files}`, keep: "Keep running" })}
      />
    )
  } else if (running) {
    const estimate = estimateOf(events)
    const step = currentStep(events.steps)
    const resolve = events.progressByStep["resolve-candidates"]
    const resolveEnded = events.steps.some((s) => s.name === "resolve-candidates")
    body = (
      <JobProgress
        title={timeLeft(estimate) ?? (resolveEnded ? doing(step) : "Estimating time left")}
        counted={triedOf(events, "resolve-candidates", "newer versions tried") ?? doing(step)}
        progress={resolve ? { done: resolve.done, total: resolve.total } : undefined}
        estimating={!resolve}
        log={events.log}
        logCount={events.logCount}
        live
        note="Keeps running if you leave this page"
        cancel={cancel({ lost: "The work so far stops here. Your package.json is kept.", keep: "Keep running" })}
      />
    )
  } else if (analysis.state === "done") {
    body = (
      <>
        <h1 className="text-[28px] font-bold tracking-tight text-ink">Analysis finished</h1>
        <div className="mt-7 flex justify-end">
          <Button type="button" size="page" onClick={() => onNavigateStep("review")}>
            Review
            <ArrowRight aria-hidden="true" />
          </Button>
        </div>
      </>
    )
  } else if (analysis.state === "failed") {
    const cause = analysisCause(analysis, project.ecosystem)
    body = (
      <FailureBlock
        projectId={projectId}
        analysisId={analysis.id}
        heading="Analysis stopped"
        sub={keptLine(cause.diagnosis !== files)}
        cause={cause}
        tone="failure"
        actions={
          cause.action === "without" && cause.without ? (
            <>
              {replace(false)}
              {again(cause.without.length === 1 ? `Analyse without ${cause.without[0]}` : `Analyse without these ${cause.without.length}`, cause.without)}
            </>
          ) : cause.action === "replace" ? (
            replace(true)
          ) : (
            again("Retry")
          )
        }
      />
    )
  } else {
    const cancelled = analysis.state === "cancelled"
    body = (
      <FailureBlock
        projectId={projectId}
        analysisId={analysis.id}
        heading={cancelled ? "Analysis cancelled" : "Analysis interrupted"}
        sub={cancelled ? kept : `The server restarted ${analysis.neverStarted ? "before it started" : "while it ran"}. ${files}`}
        tone="neutral"
        actions={
          <>
            {replace(false)}
            {again("Start again")}
          </>
        }
      />
    )
  }

  const screenRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!headingAfterRestart || analysis.state === "interrupted" || analysis.state === "cancelled" || analysis.state === "failed") return
    headingAfterRestart = false
    const heading = screenRef.current?.querySelector("h1")
    if (!heading) return
    heading.tabIndex = -1
    heading.focus()
  }, [analysis.id, analysis.state])

  return (
    <div ref={screenRef} className="animate-enter mx-auto flex w-full max-w-190 flex-1 flex-col px-5 py-9">
      <StepBar steps={steps} />
      {body}
      {cancelError ? <ProblemNotice status={cancelError.status} problem={cancelError.problem} className="mt-4" /> : null}
      {restartError ? <ProblemNotice status={restartError.status} problem={restartError.problem} className="mt-4" /> : null}
    </div>
  )
}
