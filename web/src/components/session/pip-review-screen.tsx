import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { ArrowRight, ArrowUpRight, ChevronDown, ChevronRight, CircleAlert, CornerDownRight, CircleX, Cpu, FileText, FileUp, LoaderCircle, Lock, Minus, Package, PackageMinus, PackageX, Pause, Plus, Shield } from "lucide-react"
import { Fragment, useId, useRef, useState, type ReactNode } from "react"

import { ApiError, ProblemError } from "@/api/client"
import { checkReview, getSelection, queueAnalysis, queueExport, setPipPython, resolveSelection, type Analysis, type ExportRequest, type PipSelection, type Project, type ReasonNeed } from "@/api/projects"
import type { components } from "@/api/schema"
import { ProblemNotice } from "@/components/problem-notice"
import { ToolsWaitNotice } from "@/components/tools-wait-notice"
import { publishes } from "@/components/session/analysis-screen"
import { useInstance } from "@/components/ephemeral"
import { AnalysisWarnings } from "@/components/session/analysis-warnings"
import { PipWheels } from "@/components/session/pip-wheels"
import { ReadySummary } from "@/components/session/ready-summary"
import { CveTable, MissingRows, ReasonBand, ReasonRow, RefusedRows } from "@/components/session/reasons-block"
import { SignalsSection, signalDecision } from "@/components/session/signals-band"
import { AddDecidePanel, PinnedIn, PipDecidePanel, PipJumpPanel, SeverityCounts, SeverityMark, SignalDecidePanel, VersionChange, pipCve, releaseAge, severityOf, signalledOf } from "@/components/session/review-panels"
import { VersionList, YourChoice, type VersionOption } from "@/components/session/version-list"
import { StepBar, type StepId } from "@/components/step-bar"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { useMovedPins } from "@/hooks/use-moved-pins"
import { useAskedState, useReasons } from "@/hooks/use-selection"
import { useSettled } from "@/hooks/use-settled"
import { askWhileToolsMissing, toolsMissing, useToolsWait } from "@/hooks/use-tools-wait"
import { needGroups, needKey, reasonsFor } from "@/lib/addReview"
import { askedChoice, askedSelection, latestExportAt, pipSelection, sealedChoice } from "@/lib/exportSelection"
import { pipCheckedNeeds } from "@/lib/requiredReasons"
import {
  onChosenSet,
  pinGroups,
  pipCveTotals,
  pipGroups,
  pipNeededReasons,
  pipReasonsToSend,
  pipReasonWritten,
  pipVector,
  pipWaiting,
  pinnedPlaces,
  pipName,
  pythonNeed,
  ranked,
  sameLine,
  wheelPlatform,
  withoutFix,
  type PinRow,
  type PipAnalysisResult,
  type PipGroupKey,
  type PipNeededReason,
  type PipPackage,
} from "@/lib/pipReview"
import { sessionSteps } from "@/lib/sessionSteps"
import { cn, latestByDate } from "@/lib/utils"

type PipTarget = components["schemas"]["PipTarget"]
type PipPin = NonNullable<PipAnalysisResult["pins"]>[number]
type PipCandidate = PipPin["candidates"][number]
type PinVersions = { options: VersionOption[]; jump?: VersionOption }

const BLOCKS: Record<NonNullable<PipCandidate["blocks"]>[number], NonNullable<VersionOption["blocked"]>> = {
  yanked: "Yanked",
  "no-wheel": "No wheel for the target",
  "too-recent": "Too recent",
  unresolvable: "Does not resolve",
}

/**
 * A pin's versions for its list: the pinned one, then the newer ones of its line oldest first (the proposed
 * one too when the policy proposes it outside the line), and its jump. Key versions are those the analysis
 * marked, the proposed one and the latest of the line.
 */
function versionsOf(pin: PipPin, pinned: PipPackage | undefined, now: Date): PinVersions {
  const own = pinned?.cves ?? []
  const line = pin.candidates.filter((c) => sameLine(pin.version, c.version) || c.version === pin.proposed)
  const latest = line.find((c) => sameLine(pin.version, c.version))?.version
  const option = (c: PipCandidate): VersionOption => ({
    version: c.version,
    ...(c.version === pin.proposed ? { label: "Proposed" as const } : {}),
    ...(c.blocks?.length ? { blocked: BLOCKS[c.blocks[0]] } : {}),
    analysed: c.analysed === true,
    ...(c.vector ? { counts: c.vector } : {}),
    ...(c.uploaded ? { age: releaseAge(c.uploaded, now) } : {}),
    key: c.key === true || c.version === pin.proposed || c.version === latest,
  })
  const uploaded = pinned?.wheel?.uploadedAt
  const current: VersionOption = { version: pin.version, label: "Current", analysed: true, counts: pipVector(own), ...(uploaded ? { age: releaseAge(uploaded, now) } : {}), key: true }
  const jump = pin.jump === pin.proposed ? undefined : pin.candidates.find((c) => c.version === pin.jump)
  return { options: [current, ...line.map(option).reverse()], ...(jump ? { jump: option(jump) } : {}) }
}

// The analysis counts a newer version over what it resolves alone, and the pinned one as the package alone.
const COUNTED = "Current counts the CVEs of the pinned package alone. A newer version counts those of every package it resolves with."

const plural = (n: number, one: string, many: string) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`
const total = (vector: number[]) => vector.reduce((sum, n) => sum + n, 0)
const andList = (items: string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`)
const mono = "font-mono text-[12.5px] [font-variant-ligatures:none] [overflow-wrap:anywhere]"
// A group lists this many rows before Show all.
const FIRST_ROWS = 12
// The packages pulled in list this many before Show all.
const PULLED_FIRST = 10

/** The deployment's pip target in one line; on Check, its info button with the two commands that check it. */

const RELEASE = /^v?(\d+(?:\.\d+)*)(.*)$/
// A pre-release (a, b, rc, dev) comes before its release, any other suffix (post) after it.
const suffixRank = (rest: string) => (rest === "" ? 0 : /^[-_.]?(a|b|c|rc|alpha|beta|pre|preview|dev)/i.test(rest) ? -1 : 1)

/** Versions in version order, so 1.26.5 comes before 1.26.17; an unreadable one goes last, as written. */
export function sortVersions(versions: string[]): string[] {
  return [...versions].sort((a, b) => {
    const x = RELEASE.exec(a.trim())
    const y = RELEASE.exec(b.trim())
    if (!x || !y) return x ? -1 : y ? 1 : a.localeCompare(b)
    const p = x[1].split(".").map(Number)
    const q = y[1].split(".").map(Number)
    for (let i = 0; i < Math.max(p.length, q.length); i++) {
      const d = (p[i] ?? 0) - (q[i] ?? 0)
      if (d !== 0) return d
    }
    return suffixRank(x[2]) - suffixRank(y[2]) || x[2].localeCompare(y[2], undefined, { numeric: true })
  })
}

export function PipTargetLine({ target, explain = false }: { target: PipTarget; explain?: boolean }) {
  return (
    <span>
      {explain ? "pip · " : null}Python <span className="figure text-ink-2">{target.python}</span> · {target.os} {target.cpu} · glibc{" "}
      <span className="figure text-ink-2">{target.glibc}</span>
      {explain ? (
        <>
          {" "}
          <Term id="target">
            <span className="mt-2 block font-medium text-ink">Check on one of them</span>
            <span className="mt-1 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 font-mono text-xs [overflow-wrap:anywhere]">
              <span className="text-ink">python3 -VV</span>
              <span>{`Python ${target.python}`}</span>
              <span className="text-ink">ldd --version</span>
              <span>{`ldd (GNU libc) ${target.glibc}`}</span>
            </span>
          </Term>
        </>
      ) : null}
    </span>
  )
}

/** The Check step of a pip crossing read back: the files it was analysed from and its target. The server serves no file's content. */
export function PipCrossingCheck({ project, analysis, onNavigateStep }: { project: Project; analysis?: Analysis; onNavigateStep: (step: StepId) => void }) {
  const steps = sessionSteps({ project, analysis, current: "drop", onNavigate: onNavigateStep })
  const files = analysis?.pipResult?.files ?? []
  const target = analysis?.pipResult?.target ?? project.pipTarget
  return (
    <div className="animate-enter mx-auto flex w-full max-w-190 flex-1 flex-col px-5 py-9">
      <StepBar steps={steps} />
      <h1 className="text-[28px] font-bold tracking-tight text-ink [overflow-wrap:anywhere]">{`Update ${project.name}`}</h1>
      {target ? (
        <p className="mt-1 mb-5 text-muted">
          <PipTargetLine target={target} explain />
        </p>
      ) : null}
      {files.length > 0 ? (
        <div className="overflow-hidden rounded-xl border border-rule bg-bg">
          <p className="flex min-h-12 items-center gap-2.5 border-b border-rule px-4 py-2 text-[15px] text-ink-2">
            <FileText aria-hidden="true" className="size-4 flex-none text-ink-2" />
            <span className="figure text-ink">{plural(files.length, "requirements file", "requirements files")}</span>
          </p>
          <ul>
            {files.map((file) => (
              <li key={file} className={cn("border-b border-rule px-4 py-2.5 last:border-b-0 text-ink", mono)}>
                {file}
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <p className="text-muted">This crossing lists its files once its analysis has read them.</p>
      )}
    </div>
  )
}

interface PipReviewScreenProps {
  project: Project
  analysis: Analysis
  onNavigateStep: (step: StepId) => void
}

type Opened = { kind: PipNeededReason["kind"] | "missing" | "signal"; name: string }

/** How long the page waits after a change before it asks the check again. */
const SETTLE_MS = 250
/** How often the page reads a chosen set while the server resolves it. */
const POLL_MS = 1000

/**
 * The set a pip review's choices make, as the server keeps it: posted once per settled choice, then read
 * until it resolves or fails. choice is the selection as JSON, "" when the choices are the proposal's.
 */
function useChosenSet(projectId: string, analysisId: string, choice: string) {
  const posted = useQuery({
    queryKey: ["pip-selection", projectId, analysisId, choice],
    queryFn: () => resolveSelection(projectId, analysisId, JSON.parse(choice) as Record<string, string>),
    enabled: choice !== "",
    staleTime: Infinity,
  })
  const key = posted.data?.state === "running" ? posted.data.key : ""
  const polled = useQuery({
    queryKey: ["pip-selection", projectId, analysisId, "key", key],
    queryFn: () => getSelection(projectId, analysisId, key),
    enabled: key !== "",
    staleTime: Infinity,
    refetchInterval: (query) => (query.state.data?.state === "running" ? POLL_MS : false),
  })
  return { data: polled.data ?? posted.data, error: posted.error ?? polled.error }
}

/**
 * The analysis read with a resolved chosen set as its proposed set. A record with no set is the proposal,
 * or the pins as written when it moves nothing.
 */
function shippedBy(result: PipAnalysisResult, kept: PipSelection): PipAnalysisResult {
  if (kept.set) {
    const { packages, advisories, signals, malicious } = kept.set
    return { ...result, proposed: { ...result.proposed, packages }, advisories, signals, malicious }
  }
  return Object.keys(kept.selection).length === 0 ? { ...result, proposed: { ...result.proposed, packages: result.packages } } : result
}

/**
 * The Review step of a pip crossing: what holds Seal first (a package with no wheel, then the reasons a
 * major jump, a CVE with no fix and a yanked release need), then the set against its previous crossing.
 * A reason is written in a panel, or the files are replaced by a new crossing of the project.
 */
export function PipReviewScreen({ project, analysis, onNavigateStep }: PipReviewScreenProps) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const reasons = useReasons(analysis.id)
  const [open, setOpen] = useState<Set<PipGroupKey>>(new Set())
  const [opened, setOpened] = useState<Opened | null>(null)
  // The ranked pin whose jump out of its major is open.
  const [jumping, setJumping] = useState<string | null>(null)
  // The developer's own pick per pin, where it differs from the proposal.
  // Opened again, Review starts on the choice a stopped export of this analysis was asked for, or else on
  // the one the last done export sealed.
  const lastSealed = latestByDate(project.exports?.filter((e) => e.analysisId === analysis.id && e.state === "done"))
  const askedFor = askedSelection(project.exports, analysis.id)
  const [chosen, setChosen, seedChosen] = useAskedState(askedFor, latestExportAt(project.exports, analysis.id), (selection) => askedChoice(analysis.pipResult?.pins ?? [], selection), () => sealedChoice(analysis.pipResult?.pins ?? [], lastSealed))
  const moved = useMovedPins(project.id, lastSealed, Boolean(analysis.pipResult && ranked(analysis.pipResult)))
  const [seeded, setSeeded] = useState(false)
  if (moved.state === "none" && !seeded) {
    setSeeded(true)
    if (!askedFor && Object.keys(chosen).length === 0) seedChosen(sealedChoice(analysis.pipResult?.pins ?? [], lastSealed, true))
  }
  const causeId = useId()
  // A ranked analysis is reviewed on the set its proposal ships: its reasons, wheels and counts.
  const written = analysis.pipResult
  const isRanked = written ? ranked(written) : false
  const proposal = Object.fromEntries((isRanked ? (written?.pins ?? []) : []).flatMap((pin) => (pin.proposed && pin.proposed !== pin.version ? [[pin.name, [pin.proposed]]] : [])))
  const asProposed = isRanked && written ? pinGroups(written, chosen) : undefined
  const proposedRows = asProposed ? [...asProposed.updated, ...asProposed.kept, ...asProposed.unchanged] : []
  const rowNames = new Set(proposedRows.map((row) => row.name))
  // A pin the reasons block holds has no row, so it moves as the proposal does unless the developer picked it.
  const selection = { ...Object.fromEntries(Object.entries(proposal).filter(([name]) => !rowNames.has(name))), ...pipSelection(proposedRows, chosen) }
  // Choices off the proposal make a set of their own, which the server resolves before Seal opens.
  const choice = Object.keys(chosen).length > 0 ? JSON.stringify(Object.fromEntries(Object.entries(selection).map(([name, [version]]) => [name, version]))) : ""
  const settledChoice = useSettled(choice, SETTLE_MS)
  const kept = useChosenSet(project.id, analysis.id, settledChoice)
  const keptNow = choice !== "" && settledChoice === choice ? kept.data : undefined
  const keptError = choice !== "" && settledChoice === choice ? kept.error : null
  const keptSet = keptNow?.state === "resolved" ? keptNow : undefined
  const keptFailed = keptNow?.state === "failed" || keptNow?.state === "interrupted" ? keptNow : undefined
  const checkingSet = choice !== "" && !keptSet && !keptFailed && !keptError
  const shipping = written && keptSet ? shippedBy(written, keptSet) : written
  const result = shipping && isRanked ? onChosenSet(shipping) : shipping
  const pinned = isRanked && shipping ? pinGroups(shipping, chosen) : undefined
  if (pinned && written && Object.keys(chosen).length > 0) {
    // A pick moves the counts, never the row under the pointer: updated pins keep the proposal's order, and
    // one a pick moves in comes after them.
    const order = new Map(pinGroups(written, {}).updated.map((row, i) => [row.name, i]))
    const at = (name: string) => order.get(name) ?? order.size
    pinned.updated.sort((a, b) => at(a.name) - at(b.name) || a.name.localeCompare(b.name))
  }
  // The export's own check answers what a left-out pin and the chosen set need; the last answer stays until
  // the next one comes, so its needs shape the next request.
  const [lastNeeds, setLastNeeds] = useState<ReasonNeed[]>([])
  // Under review.yanked: refuse a yanked release takes no reason: Review says so before Seal.
  const yankedRefused = useInstance().data?.policy.review.yanked === "refuse"
  const own = result ? pipNeededReasons(result) : []
  const shipped = new Set(result?.packages.map((pkg) => pkg.name))
  const asked = [...own, ...pipCheckedNeeds(lastNeeds).filter((need) => shipped.has(need.name) && !own.some((o) => o.key === need.key))]
  const needed = yankedRefused ? asked.filter((need) => need.kind !== "yanked") : asked
  const refused = yankedRefused ? asked.filter((need) => need.kind === "yanked").map((need) => need.name) : []
  const missingNeeds = lastNeeds.filter((need) => need.kind === "missing")
  const missingReasons = reasonsFor(missingNeeds, reasons.reasons)
  // A signal's need comes from the check alone: the page counts none of its own.
  const signalNeeds = lastNeeds.filter((need) => need.kind === "signal")
  const signalReasons = reasonsFor(signalNeeds, reasons.reasons)
  const request: ExportRequest = { selection, includeProject: false, reasons: [...pipReasonsToSend(needed, reasons.reasons).filter((r) => r.text !== ""), ...missingReasons, ...signalReasons] }
  const sent = JSON.stringify(request)
  const settled = useSettled(sent, SETTLE_MS)
  const check = useQuery({
    // A chosen set's state is part of the question: the check answers again once the set resolves.
    queryKey: ["review-check", project.id, analysis.id, settled, keptNow?.state ?? ""],
    queryFn: ({ signal }) => checkReview(project.id, analysis.id, JSON.parse(settled) as ExportRequest, signal),
    placeholderData: keepPreviousData,
    staleTime: Infinity,
    enabled: Boolean(result) && analysis.state === "done" && !checkingSet,
    // The tools turn ready on their own, so the page asks again until the answer changes.
    refetchInterval: askWhileToolsMissing,
  })
  const heading = useRef<HTMLHeadingElement>(null)
  const toolsWait = useToolsWait(check, heading)
  const answer = check.data
  if (answer && answer.needs !== lastNeeds) setLastNeeds(answer.needs)
  // Seal reads only the answer to the request as it stands.
  const current = !check.isError && !check.isPlaceholderData && !check.isFetching && settled === sent ? answer : undefined
  const setCause = checkingSet
    ? "Checking the set with your choices"
    : keptFailed?.state === "failed"
      ? `The set with your choices does not resolve: ${keptFailed.cause ?? "uv gave no cause"}`
      : keptFailed
        ? "The set with your choices was interrupted: choose the versions again."
        : keptError
          ? `The set with your choices was not checked: ${keptError instanceof ProblemError ? (keptError.problem?.detail ?? keptError.problem?.title ?? keptError.message) : keptError.message}`
          : undefined

  // A new analysis of the project without the pins the index lacks; the crossing opens on it.
  const leave = useMutation({
    mutationFn: (names: string[]) => queueAnalysis(project.id, analysis.id, names),
    onSuccess: async (created) => {
      await queryClient.invalidateQueries({ queryKey: ["project", project.id] })
      void navigate({ to: "/crossings/$projectId", params: { projectId: project.id }, search: { analysis: created.id } })
    },
  })
  const leaveError = leave.error instanceof ApiError ? leave.error : null

  // The target moves to the Python a fix needs, then a retry of this analysis reads it, keeping what it left out; the crossing opens on it.
  const raise = useMutation({
    mutationFn: async (python: string) => {
      // The Python this Review shows: the server answers 409 when another change moved it since.
      await setPipPython(project.id, result?.target.python ?? "", python)
      return queueAnalysis(project.id, analysis.id)
    },
    onSuccess: async (created) => {
      await queryClient.invalidateQueries({ queryKey: ["project", project.id] })
      void navigate({ to: "/crossings/$projectId", params: { projectId: project.id }, search: { analysis: created.id } })
    },
  })
  const raiseError = raise.error instanceof ProblemError ? (raise.error.problem?.detail ?? raise.error.problem?.title ?? raise.error.message) : raise.error?.message

  const sealMutation = useMutation({
    mutationFn: () => queueExport(project.id, analysis.id, request),
    onSuccess: (created) => {
      queryClient.setQueryData(["project", project.id], (prev: Project | undefined) => (prev ? { ...prev, exports: [...(prev.exports ?? []), created] } : prev))
      onNavigateStep("export")
    },
    // The check answered before the tools went missing: drop it so the page waits with them.
    onError: (error) => {
      if (toolsMissing(error)) void queryClient.invalidateQueries({ queryKey: ["review-check", project.id, analysis.id] })
    },
  })
  const sealError = sealMutation.error instanceof ProblemError ? sealMutation.error : null
  const refusal = pipRefusal(sealMutation.error)
  const steps = sessionSteps({ project, analysis, current: "review", onNavigate: onNavigateStep })
  const replace = () => void navigate({ to: "/update", search: { from: project.id } })

  // Only a finished analysis has a scan to report: a failed one may still carry what it blocked on.
  if (!result || analysis.state !== "done") {
    const noWheel = result ? pipWaiting(result, {}).noWheel : []
    return (
      <div className="animate-enter mx-auto flex w-full max-w-190 flex-1 flex-col px-5 py-9">
        <StepBar steps={steps} />
        {result && noWheel.length > 0 ? <NoWheelBlock result={result} names={noWheel} onReplace={replace} /> : null}
        <div className="flex flex-col items-start gap-3">
          <p className="text-muted">
            {analysis.state === "failed" || analysis.state === "cancelled" || analysis.state === "interrupted"
              ? "This analysis did not finish, so there is nothing to review."
              : "The analysis is still running. Its review opens here once it finishes."}
          </p>
          <Button onClick={() => onNavigateStep("analysis")}>Go to the analysis</Button>
        </div>
      </div>
    )
  }

  const waiting = pipWaiting(result, reasons.reasons)
  waiting.missing = needed.filter((need) => !pipReasonWritten(reasons.reasons[need.key])).map((need) => need.name)
  const groups = pipGroups(result)
  const totals = pinned ? { before: pinned.before, after: pinned.after } : pipCveTotals(result)
  const missingWaiting = missingNeeds.filter((need) => !need.covered).map((need) => need.dependencies[0])
  const signalWaiting = needGroups(signalNeeds).filter((g) => !g.covered).length
  const refusals = answer?.refusals ?? []
  const reasonsWaiting = waiting.missing.length + missingWaiting.length + signalWaiting
  const things = waiting.noWheel.length + refused.length + reasonsWaiting + refusals.length
  const ready = things === 0
  const title = toolsWait ? "This instance is still preparing its tools" :
    !answer && (result.without?.length ?? 0) > 0 ? "Checking the review" : ready ? "Ready to seal" : things === 1 ? "One thing needs you" : `${plural(things, "thing", "things")} need you`
  const shownNames = new Map(result.packages.map((pkg) => [pkg.name, pipName(pkg)]))
  const shownOf = (names: string[]) => names.map((name) => shownNames.get(name) ?? name)
  const waitingNames = [...missingWaiting, ...shownOf([...new Set(waiting.missing)])]
  // A pin the index does not hold gets no wheel: the archive goes without it, with a reason.
  const notOnIndex = new Set(result.blocking.filter((b) => b.kind === "missing").map((b) => b.name))
  const wheelless = shownOf(waiting.noWheel.filter((name) => !notOnIndex.has(name)))
  const absent = shownOf(waiting.noWheel.filter((name) => notOnIndex.has(name)))
  const blockedCause = [
    ...(wheelless.length > 0 ? [`${andList(wheelless)} ${wheelless.length === 1 ? "has" : "have"} a wheel for the target`] : []),
    ...(absent.length > 0 ? [`${andList(absent)} ${absent.length === 1 ? "is" : "are"} not in the archive, with a reason`] : []),
  ]
  const cause = moved.state === "reading" ? "Reading what the last archive sealed" :
    toolsWait ? "Opens once its tools are ready." :
    setCause ? setCause :
    waiting.noWheel.length > 0
      ? `Opens once ${blockedCause.join(" and ")}.`
      : refused.length > 0
        ? `This instance refuses every yanked release: ${andList(shownOf(refused))} cannot cross.`
        : refusals.length > 0
        ? refusals.join(" ")
        : signalWaiting > 0
        ? `Opens once ${plural(reasonsWaiting, "package has", "packages have")} a reason.`
        : waitingNames.length > 0
        ? `Opens once ${andList(waitingNames)} ${waitingNames.length === 1 ? "has" : "have"} a reason.`
        : check.isError
          ? "Opens once the check answers."
          : !current
            ? "Checking the review."
            : current.ready
              ? undefined
              : current.reasonProblems.length > 0
                ? "Opens once each reason reads right."
                : current.refusals.length > 0
                  ? current.refusals.join(" ")
                  : "Opens once the check is ready."
  const offered = result.missing?.offered ? result.missing.dependencies.filter((d) => d.direct).map((d) => d.name) : []
  const offer = offered.length > 0 ? { names: offered, pending: leave.isPending, onPress: () => leave.mutate(offered) } : undefined

  const byName = new Map(result.packages.map((pkg) => [pkg.name, pkg]))
  const order: PipGroupKey[] = result.previous ? ["changed", "added", "fix", "unchanged"] : ["fix", "packages"]
  const shown = order.filter((key) => groups[key].length > 0)
  const hasNoWheel = waiting.noWheel.length > 0
  const hasCveBand = needed.some((need) => need.kind === "cve-without-fix")
  // The severities are explained at the first row that shows them: the CVE band's, else the first open group's.
  const severityAt = hasCveBand
    ? undefined
    : shown
        .filter((key) => open.has(key))
        .flatMap((key) => groups[key].slice(0, FIRST_ROWS).map((pkg) => ({ key, pkg })))
        .find(({ key, pkg }) => total(rowVector(key, pkg)) > 0)
  const wheelAt = hasNoWheel ? undefined : shown.find((key) => open.has(key))

  function toggle(key: PipGroupKey) {
    setOpen((was) => {
      const next = new Set(was)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  const openedPkg = opened ? byName.get(opened.name) : undefined
  const record = (kind: PipNeededReason["kind"], name: string) => (text: string) => {
    reasons.setReason(`${kind}:${name}`, text)
    setOpened(null)
  }

  return (
    <div className="animate-enter mx-auto flex w-full max-w-190 flex-1 flex-col px-5 py-9">
      <StepBar steps={steps} />

      <div className={ready ? "mb-1" : "mb-5"}>
        <h1 ref={heading} tabIndex={-1} className="text-[28px] font-bold tracking-tight text-ink outline-none">{title}</h1>
        {toolsWait ? <ToolsWaitNotice problem={toolsWait.problem} className="mt-3" /> : null}
        {ready ? null : (
        <p className="mt-1 flex flex-wrap items-center gap-x-1.5 text-[15px] text-muted">
          <span data-known-cves className="inline-flex flex-wrap items-center gap-x-1.5">
            <span>Known CVEs</span>
            <Term id="cve" prefer="above" />
            {totals.before ? (
              <>
                <span className="figure text-ink-2">{total(totals.before).toLocaleString("en-US")}</span>
                <ArrowRight aria-hidden="true" className="size-3.5" />
                <span className="sr-only"> to </span>
              </>
            ) : null}
            <span className="figure text-ink">{total(totals.after).toLocaleString("en-US")}</span>
          </span>
          <span aria-hidden="true">·</span>
          <Cpu aria-hidden="true" className="size-3.5" />
          <PipTargetLine target={result.target} />
        </p>
        )}
      </div>
      {moved.state === "unread" ? (
        <p role="alert" className="mb-3 rounded-lg border border-severity-critical/40 bg-severity-critical/5 p-4 text-sm text-ink">
          {`The choice the last archive sealed did not read: ${moved.error.problem?.detail ?? moved.error.problem?.title ?? moved.error.message}. Review shows the proposal.`}
        </p>
      ) : null}
      {ready ? <ReadySummary before={pinned ? totals.before : undefined} after={totals.after} checkedTogether pins={{ pins: result.packages.filter((pkg) => pinnedPlaces(pkg).length > 0).length, files: result.files.length }} /> : null}

      <RefusedRows refusals={refusals} />

      <AnalysisWarnings warnings={result.warnings} />

      <MissingRows needs={missingNeeds} without={result.without ?? []} reasons={missingReasons} onDecide={(name) => setOpened({ kind: "missing", name })} />

      {hasNoWheel ? <NoWheelBlock result={result} names={waiting.noWheel} onReplace={replace} offer={offer} /> : null}
      {leaveError ? <ProblemNotice status={leaveError.status} problem={leaveError.problem} className="mb-3" /> : null}

      <SignalsSection needs={signalNeeds} signalled={result.signals ?? []} reasons={signalReasons} total={result.packages.length} onDecide={(key) => setOpened({ kind: "signal", name: key })} />

      <PipReasons
        result={result}
        needed={needed}
        refused={refused}
        reasons={reasons.reasons}
        explainSeverity={!ready}
        explainWheel={!hasNoWheel}
        pinnedOf={(name) => written?.pins?.find((pin) => pin.name === name)?.version}
        onOpen={(kind, name) => (kind === "major-jump" && written?.pins?.some((pin) => pin.name === name && pin.jump) ? setJumping(name) : setOpened({ kind, name }))}
      />

      {ready && !pinned ? <FixesBlock packages={result.packages.filter((pkg) => pkg.cves.some((cve) => !withoutFix(cve)))} /> : null}
      {ready ? <PipWheels result={result} /> : null}

      {pinned && written ? (
        <PinGroups
          groups={pinned}
          explainSeverity={!ready && !hasCveBand}
          explainJump={!needed.some((need) => need.kind === "major-jump")}
          versions={(name) => {
            const pin = written.pins?.find((p) => p.name === name)
            return pin && pin.candidates.length > 0 ? versionsOf(pin, written.packages.find((pkg) => pkg.name === name), new Date()) : undefined
          }}
          chosen={chosen}
          marked={new Set(keptFailed?.pins ?? [])}
          onJump={setJumping}
          onChoose={(name, version) => {
            const pin = written.pins?.find((p) => p.name === name)
            setChosen((was) => {
              const next = { ...was, [name]: version }
              if (version === (pin?.proposed ?? pin?.version)) delete next[name]
              return next
            })
          }}
        />
      ) : null}

      {!pinned && !ready && shown.length > 0 ? (
        <div className="overflow-hidden rounded-xl border border-rule bg-bg">
          {shown.map((key, index) => (
            <Group
              key={key}
              kind={key}
              first={index === 0}
              packages={groups[key]}
              open={open.has(key)}
              onToggle={() => toggle(key)}
              severityAt={severityAt?.key === key ? severityAt.pkg.name : undefined}
              explainWheel={wheelAt === key}
            />
          ))}
        </div>
      ) : null}

      <div className="mt-7 flex flex-wrap items-center justify-end gap-x-4 gap-y-2">
        {/* Always there, so a screen reader hears the chosen set's state as it changes. */}
        <p id={causeId} aria-live="polite" className={cn("text-[13px] text-muted [overflow-wrap:anywhere]", !cause && "sr-only")}>
          {cause}
        </p>
        <Button
          size="page"
          aria-disabled={cause || sealMutation.isPending ? true : undefined}
          aria-describedby={cause ? causeId : undefined}
          onClick={() => {
            if (!cause && !sealMutation.isPending) sealMutation.mutate()
          }}
        >
          {sealMutation.isPending ? <LoaderCircle aria-hidden="true" className="motion-safe:animate-spin" /> : <Lock aria-hidden="true" />}
          {sealMutation.isPending ? "Sealing" : "Seal"}
        </Button>
      </div>
      {refusal ? <PipSealRefusal rules={refusal} onReplace={replace} /> : sealError ? <ProblemNotice status={sealError.status} problem={sealError.problem} className="mt-3" /> : null}

      {jumping && written
        ? (() => {
            const pin = written.pins?.find((p) => p.name === jumping)
            const pkg = written.packages.find((p) => p.name === jumping)
            const jump = pin?.candidates.find((c) => c.version === pin.jump)
            if (!pin || !pkg || !jump) return null
            const key = `major-jump:${pin.name}`
            const keep = chosen[pin.name] !== undefined && chosen[pin.name] !== jump.version ? chosen[pin.name] : (pin.proposed ?? pin.version)
            return (
              <PipJumpPanel
                pkg={pkg}
                reason={reasons.reasons[key] ?? ""}
                choice={{
                  keep,
                  to: jump.version,
                  ...(jump.uploaded ? { age: releaseAge(jump.uploaded) } : {}),
                  before: pipVector(pkg.cves),
                  after: pipVector(pkg.cves.filter((cve) => !jump.fixes?.includes(cve.id))),
                  onKeep: () => {
                    reasons.setReason(key, "")
                    setChosen((was) => {
                      const next = { ...was }
                      if (next[pin.name] === jump.version) delete next[pin.name]
                      return next
                    })
                    setJumping(null)
                  },
                }}
                onRecord={(text) => {
                  reasons.setReason(key, text)
                  setChosen((was) => ({ ...was, [pin.name]: jump.version }))
                  setJumping(null)
                }}
                onReplace={replace}
                onClose={() => setJumping(null)}
              />
            )
          })()
        : null}
      {opened && openedPkg && opened.kind === "major-jump" ? (
        <PipJumpPanel
          pkg={openedPkg}
          reason={reasons.reasons[`major-jump:${openedPkg.name}`] ?? ""}
          onRecord={record("major-jump", openedPkg.name)}
          onReplace={replace}
          onClose={() => setOpened(null)}
        />
      ) : null}
      {opened?.kind === "signal"
        ? (() => {
            const item = signalledOf(opened.name, signalNeeds, result.signals ?? [])
            if (item) {
              return (
                <SignalDecidePanel
                  item={item}
                  flow="pip"
                  reason={reasons.reasons[opened.name] ?? ""}
                  onClose={() => setOpened(null)}
                  onRecord={(_, text) => {
                    reasons.setReason(opened.name, text)
                    setOpened(null)
                  }}
                />
              )
            }
            const decision = signalDecision(opened.name, signalNeeds, result.signals ?? [])
            if (!decision) return null
            return (
              <AddDecidePanel
                name={decision.name}
                version={decision.version}
                cves={[]}
                publisher={decision.publisher}
                fact={decision.fact}
                reason={reasons.reasons[opened.name] ?? ""}
                onClose={() => setOpened(null)}
                onRecord={(choice) => {
                  if (choice.carry) reasons.setReason(opened.name, choice.reason)
                  setOpened(null)
                }}
              />
            )
          })()
        : null}
      {opened?.kind === "missing"
        ? (() => {
            const left = result.without?.find((d) => d.name === opened.name)
            const version = missingNeeds.find((n) => n.dependencies[0] === opened.name)?.version ?? left?.version ?? ""
            const key = needKey({ kind: "missing", dependencies: [opened.name] })
            return (
              <AddDecidePanel
                name={opened.name}
                version={version}
                cves={[]}
                publisher={{ state: "not-available" }}
                missing
                fact={`${opened.name} ${version} is not on ${left?.registry ?? "the index"}. The archive does not carry it.`}
                reason={reasons.reasons[key] ?? ""}
                onClose={() => setOpened(null)}
                onRecord={(choice) => {
                  if (choice.carry) reasons.setReason(key, choice.reason)
                  setOpened(null)
                }}
              />
            )
          })()
        : null}
      {opened && openedPkg && opened.kind !== "major-jump" && opened.kind !== "missing" && opened.kind !== "signal" ? (
        <PipDecidePanel
          pkg={openedPkg}
          kind={opened.kind}
          advisories={result.advisories}
          target={result.target}
          reason={reasons.reasons[`${opened.kind}:${openedPkg.name}`] ?? ""}
          onRecord={record(opened.kind, openedPkg.name)}
          onReplace={replace}
          onClose={() => setOpened(null)}
          raise={{ pending: raise.isPending, error: raiseError, onRaise: (python) => raise.mutate(python) }}
        />
      ) : null}
    </div>
  )
}

interface Offer {
  /** The pins the server offers to analyse without. */
  names: string[]
  pending: boolean
  onPress: () => void
}

/**
 * The red block of the packages the target cannot install, with Replace files in its band and, for pins
 * the index does not hold when the server offers it, Analyse without.
 */
function NoWheelBlock({ result, names, onReplace, offer }: { result: PipAnalysisResult; names: string[]; onReplace: () => void; offer?: Offer }) {
  const hosts = new Set(names.map((name) => result.blocking.find((b) => b.name === name)).map((b) => (b?.kind === "missing" ? b.registry : undefined)))
  // A block whose every row is a pin the index does not hold says so, as its rows do.
  const host = hosts.size === 1 ? [...hosts][0] : undefined
  const what = host ? `not on ${host}` : "with no wheel for the target"
  const heading = `${plural(names.length, "package", "packages")} ${what}`
  return (
    <section aria-label={heading} className="mb-3 overflow-hidden rounded-xl border border-bad-line bg-bg">
      <div className="flex min-h-12 flex-wrap items-center gap-x-2.5 gap-y-1 border-b border-bad-line/60 bg-bad-tint px-4 py-1.5">
        <CircleX aria-hidden="true" className="size-4 flex-none text-bad" />
        <p className="text-[13px] text-ink-2">
          <span className="figure text-bad">{plural(names.length, "package", "packages")}</span> {what}
        </p>
        {host ? null : <Term id="wheel" />}
        <Button type="button" variant="outline" className="ml-auto" onClick={onReplace}>
          <FileUp aria-hidden="true" />
          Replace files
        </Button>
        {offer ? (
          <Button
            type="button"
            variant="outline"
            aria-busy={offer.pending ? true : undefined}
            onClick={() => {
              if (!offer.pending) offer.onPress()
            }}
          >
            {offer.pending ? <LoaderCircle aria-hidden="true" className="motion-safe:animate-spin" /> : <PackageMinus aria-hidden="true" />}
            {offer.pending ? "Starting" : offer.names.length === 1 ? `Analyse without ${offer.names[0]}` : `Analyse without these ${offer.names.length}`}
          </Button>
        ) : null}
      </div>
      <ul className="flex flex-col gap-1.5 p-1.5">
        {names.map((name) => {
          const pkg = result.packages.find((p) => p.name === name)
          const blocking = result.blocking.find((b) => b.name === name)
          const version = pkg?.version ?? blocking?.version ?? ""
          return (
            <li key={name} className="tinted-bad grid grid-cols-1 gap-x-3 gap-y-1 px-3 py-2.5 sm:grid-cols-[minmax(0,15rem)_minmax(0,1fr)]">
              <div className="min-w-0">
                <p className="flex flex-wrap items-baseline gap-x-1.5">
                  <span className="font-semibold text-ink [overflow-wrap:anywhere]">{pkg ? pipName(pkg) : name}</span>
                  <span className={cn(mono, "text-ink-2")}>{version}</span>
                </p>
                <PinnedIn pkg={{ pinnedAt: blocking?.pinnedAt ?? pkg?.pinnedAt, files: pkg?.files }} className="text-[12.5px] text-ink-2" />
              </div>
              <p className="min-w-0 text-[13px] text-ink sm:border-l sm:border-bad-line/60 sm:pl-3">{blocking?.kind === "missing" && blocking.registry ? `Not on ${blocking.registry}` : blocking ? publishes(blocking, result.target.python) : "Publishes no wheel for the target."}</p>
            </li>
          )
        })}
      </ul>
    </section>
  )
}

interface PipReasonsProps {
  result: PipAnalysisResult
  needed: PipNeededReason[]
  /** The yanked releases the instance's policy refuses: shown without a reason to write. */
  refused: string[]
  reasons: Record<string, string>
  /** False on Ready, whose head explains the severities. */
  explainSeverity: boolean
  /** Whether the wheel has no info button above, as the no-wheel block draws one. */
  explainWheel: boolean
  onOpen: (kind: PipNeededReason["kind"], name: string) => void
  /** A ranked pin's version as its file pins it, the base of a jump the ranking found. */
  pinnedOf: (name: string) => string | undefined
}

/** The three bands of reasons, as npm draws its two: major jumps, CVEs with no fix, yanked releases. */
function PipReasons({ result, needed, refused, reasons, explainSeverity, explainWheel, pinnedOf, onOpen }: PipReasonsProps) {
  const id = useId()
  if (needed.length === 0 && refused.length === 0) return null
  const byName = new Map(result.packages.map((pkg) => [pkg.name, pkg]))
  const rows = (kind: PipNeededReason["kind"]) => needed.filter((need) => need.kind === kind).flatMap((need) => (byName.has(need.name) ? [{ need, pkg: byName.get(need.name) as PipPackage }] : []))
  const jumps = rows("major-jump")
  const cves = rows("cve-without-fix")
  const yanked = rows("yanked")
  const refusedRows = refused.flatMap((name) => (byName.has(name) ? [byName.get(name) as PipPackage] : []))
  const carried = (list: { need: PipNeededReason }[]) => {
    const n = list.filter(({ need }) => pipReasonWritten(reasons[need.key])).length
    return n > 0 ? `, carried with ${plural(n, "reason", "reasons")}` : ""
  }
  const cveCount = new Set(cves.flatMap(({ pkg }) => pkg.cves.filter(withoutFix).map((cve) => cve.id))).size
  // A fix whose releases publish no file for the target counts as none; the band then says why.
  const noWheelFix = cves.some(({ pkg }) => pkg.cves.some((cve) => cve.noWheelFix !== undefined))
  const firstSeverities = cves[0]?.need.key

  return (
    <section aria-label="Reasons" className="mb-3">
      <div className="overflow-hidden rounded-xl border border-rule bg-bg">
        {jumps.length > 0 ? (
          <div role="group" aria-labelledby={`${id}-jumps`}>
            <ReasonBand tone="info">
              <ArrowUpRight aria-hidden="true" className="size-4 flex-none text-info" />
              <p id={`${id}-jumps`} className="text-[13px] text-ink-2">
                <span className="figure text-ink">{plural(jumps.length, "major jump", "major jumps")}</span>
                {carried(jumps)}
              </p>
              <Term id="major-jump" />
            </ReasonBand>
            <ul className="flex flex-col gap-1.5 p-1.5">
              {jumps.map(({ need, pkg }) => (
                <ReasonRow key={need.key} text={reasons[need.key]} label={pipName(pkg)} action="Jump" onAction={() => onOpen("major-jump", pkg.name)}>
                  <p data-reason-name className="font-semibold text-ink [overflow-wrap:anywhere]">
                    {pipName(pkg)}
                  </p>
                  <VersionChange before={pkg.previous?.version ?? pinnedOf(pkg.name) ?? pkg.version} after={pkg.version} />
                </ReasonRow>
              ))}
            </ul>
          </div>
        ) : null}
        {cves.length > 0 ? (
          <div role="group" aria-labelledby={`${id}-cves`} className={cn(jumps.length > 0 && "border-t border-rule")}>
            <ReasonBand tone="warn">
              <CircleAlert aria-hidden="true" className="size-4 flex-none text-warn" />
              <p id={`${id}-cves`} className="text-[13px] text-ink-2">
                <span className="figure text-ink">{plural(cveCount, "known CVE", "known CVEs")}</span> {noWheelFix ? "with no fix for the target" : "with no fixed version"}
                {cves.length > 1 ? ` in ${plural(cves.length, "package", "packages")}` : ""}
                {carried(cves)}
              </p>
              {noWheelFix && explainWheel ? <Term id="wheel" /> : null}
            </ReasonBand>
            <ul className="flex flex-col gap-1.5 p-1.5">
              {cves.map(({ need, pkg }) => {
                const kept = pkg.cves.filter(withoutFix).map(pipCve)
                const single = kept.length === 1 ? kept[0] : undefined
                // One release that fixes them all, with no wheel the target installs, is named; several are not.
                const wheelless = [...new Set(pkg.cves.flatMap((cve) => (cve.noWheelFix ? [cve.noWheelFix.version] : [])))]
                const fix = wheelless.length === 1 ? pkg.cves.find((cve) => cve.noWheelFix)?.noWheelFix : undefined
                return (
                  <ReasonRow
                    key={need.key}
                    text={reasons[need.key]}
                    label={pipName(pkg)}
                    action="Decide"
                    onAction={() => onOpen("cve-without-fix", pkg.name)}
                    more={single ? undefined : { label: `${plural(kept.length, "CVE", "CVEs")} of ${pipName(pkg)}`, content: <CveTable cves={kept} />, ruled: true }}
                  >
                    <PackageLine pkg={pkg} />
                    {pkg.pinnedAt?.map((place) => (
                      <p key={`${place.file}:${place.line}`} className="text-[12.5px] text-ink-2 [overflow-wrap:anywhere]">{`${place.file}:${place.line}`}</p>
                    ))}
                    <div className="flex flex-wrap items-center gap-x-2">
                      {single ? (
                        <>
                          <span className="font-mono text-xs text-ink-2 [font-variant-ligatures:none] [overflow-wrap:anywhere]">{single.id}</span>
                          <SeverityMark severity={severityOf(single)} />
                        </>
                      ) : (
                        <SeverityCounts vector={pipVector(pkg.cves.filter(withoutFix))} />
                      )}
                      {explainSeverity && need.key === firstSeverities ? <Term id="severity" /> : null}
                    </div>
                    {wheelless.length === 1 ? (
                      <p className="text-[12.5px] text-ink-2">
                        fixed in <span className={cn(mono, "font-semibold text-ink")}>{wheelless[0]}</span>, {fix?.publishes === "requires-python" ? `which needs ${pythonNeed(fix.requiresPython)}` : "no wheel for the target"}
                      </p>
                    ) : null}
                  </ReasonRow>
                )
              })}
            </ul>
          </div>
        ) : null}
        {yanked.length > 0 ? (
          <div role="group" aria-labelledby={`${id}-yanked`} className={cn((jumps.length > 0 || cves.length > 0) && "border-t border-rule")}>
            <ReasonBand tone="warn">
              <PackageX aria-hidden="true" className="size-4 flex-none text-warn" />
              <p id={`${id}-yanked`} className="text-[13px] text-ink-2">
                <span className="figure text-ink">{plural(yanked.length, "yanked release", "yanked releases")}</span>
                {carried(yanked)}
              </p>
              <Term id="yanked" />
            </ReasonBand>
            <ul className="flex flex-col gap-1.5 p-1.5">
              {yanked.map(({ need, pkg }) => (
                <ReasonRow key={need.key} text={reasons[need.key]} label={pipName(pkg)} action="Decide" onAction={() => onOpen("yanked", pkg.name)}>
                  <PackageLine pkg={pkg} />
                  <PinnedIn pkg={pkg} className="text-[12.5px] text-ink-2" />
                </ReasonRow>
              ))}
            </ul>
          </div>
        ) : null}
        {refusedRows.length > 0 ? (
          <div role="group" aria-labelledby={`${id}-refused`} className={cn((jumps.length > 0 || cves.length > 0) && "border-t border-rule")}>
            <ReasonBand tone="warn">
              <PackageX aria-hidden="true" className="size-4 flex-none text-bad" />
              <p id={`${id}-refused`} className="text-[13px] text-ink-2">
                <span className="figure text-ink">{plural(refusedRows.length, "yanked release", "yanked releases")}</span>, refused by this instance
              </p>
              <Term id="yanked" />
            </ReasonBand>
            <ul className="flex flex-col gap-1.5 p-1.5">
              {refusedRows.map((pkg) => (
                <li key={pkg.name} data-refused-row className="tinted-bad grid grid-cols-1 gap-x-3 gap-y-1 px-3 py-2.5 sm:grid-cols-[minmax(0,15rem)_minmax(0,1fr)]">
                  <div className="min-w-0">
                    <PackageLine pkg={pkg} />
                    <PinnedIn pkg={pkg} className="text-[12.5px] text-ink-2" />
                  </div>
                  <p className="min-w-0 text-[13px] text-ink sm:border-l sm:border-bad-line/60 sm:pl-3">Refused by this instance's policy</p>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    </section>
  )
}

/** Ready's packages that keep a known CVE a newer release fixes, each with the releases that fix it. */
function FixesBlock({ packages }: { packages: PipPackage[] }) {
  const id = useId()
  if (packages.length === 0) return null
  return (
    <section aria-labelledby={id} className="mb-3 overflow-hidden rounded-xl border border-rule bg-bg">
      <ReasonBand tone="warn">
        <CircleAlert aria-hidden="true" className="size-4 flex-none text-warn" />
        <p id={id} className="text-[13px] text-ink-2">
          <span className="figure text-ink">{plural(packages.length, "package", "packages")}</span> {packages.length === 1 ? "keeps" : "keep"} known CVEs a newer release fixes
        </p>
      </ReasonBand>
      <ul className="flex flex-col gap-1.5 p-1.5">
        {packages.map((pkg) => {
          const fixable = pkg.cves.filter((cve) => !withoutFix(cve))
          const single = fixable.length === 1 ? pipCve(fixable[0]) : undefined
          const fixes = sortVersions([...new Set(fixable.flatMap((cve) => cve.fixedVersions.filter((v) => v.trim() !== "")))])
          return (
            <li key={pkg.name} className="rounded-lg px-3 py-2.5">
              <PackageLine pkg={pkg} />
              <div className="mt-0.5 flex flex-wrap items-center gap-x-2">
                {single ? (
                  <>
                    <span className="font-mono text-xs text-ink-2 [font-variant-ligatures:none] [overflow-wrap:anywhere]">{single.id}</span>
                    <SeverityMark severity={severityOf(single)} />
                  </>
                ) : (
                  <SeverityCounts vector={pipVector(fixable)} />
                )}
              </div>
              <p className="mt-0.5 text-xs text-muted [overflow-wrap:anywhere]">
                fixed in <strong className={cn(mono, "font-semibold text-ink")}>{fixes.join(", ")}</strong>
              </p>
            </li>
          )
        })}
      </ul>
    </section>
  )
}

interface RefusalRule {
  title: string
  items: { name: string; value: string }[]
  /** Packages the server counted past the ones it named. */
  more: number
  /** The server's own lines, for a refusal that names reasons rather than packages. */
  lines?: string[]
  recovery: string
  /** Whether new files clear it. */
  replace: boolean
}

// internal/jobs words each refuse rule by its policy key; the screen names it in words.
const REFUSE_RULES: Record<string, string> = {
  "review.majorJump": "This instance refuses every major jump",
  "review.cveWithoutFix": "This instance refuses every known CVE with no fixed version",
  "review.yanked": "This instance refuses every yanked release",
}
const MORE = /^(?:and )?(\d+) more$/

function namedPackage(text: string): { name: string; value: string } {
  const jump = text.match(/^(\S+) (\S+) to (\S+) /)
  if (jump) return { name: jump[1], value: `${jump[2]} to ${jump[3]}` }
  const [name, value = ""] = text.split(" ")
  return { name, value }
}

function rulesOf(items: string[]): Pick<RefusalRule, "items" | "more"> {
  const more = items.map((item) => item.match(MORE)).find((match) => match !== null)
  return { items: items.filter((item) => !MORE.test(item)).map(namedPackage), more: more ? Number(more[1]) : 0 }
}

/**
 * The server's refusal of a pip export, rule by rule with the packages each names, read from the problem
 * internal/api answers: 400 for reasons it does not take, 409 for a set with no wheel or under a refuse
 * rule. Undefined for any other failure, which the problem notice shows as it came.
 */
export function pipRefusal(error: unknown): RefusalRule[] | undefined {
  if (!(error instanceof ProblemError || error instanceof ApiError)) return undefined
  const detail = error.problem?.detail ?? ""
  if (error.status === 400 && error.problem?.title === "invalid export reasons" && detail !== "") {
    return [{ title: "The server did not take these reasons", items: [], more: 0, lines: detail.split("; "), recovery: "Change each reason named here, then Seal again.", replace: false }]
  }
  if (error.status !== 409) return undefined
  const text = detail.replace(/^jobs: /, "")
  const noWheel = text.match(/^(\d+) packages? ha(?:s|ve) no wheel for the target, so the set cannot cross: (.+)$/)
  if (noWheel) {
    const n = Number(noWheel[1])
    const { items } = rulesOf(noWheel[2].replace(/ and (?=[^,]*$)/, ", ").split(", "))
    return [{ title: `${plural(n, "package has", "packages have")} no wheel for the target`, items, more: n - items.length, recovery: "Replace the files with pins that have a wheel for the target.", replace: true }]
  }
  const parts = text.split(/(?:^|; )(review\.[A-Za-z]+) is refuse: /)
  if (parts.length < 3 || parts[0] !== "") return undefined
  const rules: RefusalRule[] = []
  for (let i = 1; i + 1 < parts.length; i += 2) {
    const title = REFUSE_RULES[parts[i]]
    if (!title) return undefined
    rules.push({ title, ...rulesOf(parts[i + 1].split("; ")), recovery: "No reason lifts this rule: replace the files with other pins.", replace: true })
  }
  return rules
}

/** A refused Seal in the failure block's words: each rule, the packages it names, and how to clear it. */
export function PipSealRefusal({ rules, onReplace }: { rules: RefusalRule[]; onReplace: () => void }) {
  const last = rules.map((rule) => rule.replace).lastIndexOf(true)
  return (
    <div role="alert" className="animate-enter mt-4 flex flex-col gap-2">
      {rules.map((rule, index) => (
        <div key={rule.title} data-refusal className="tinted-bad grid grid-cols-[20px_minmax(0,1fr)] items-start gap-x-3 gap-y-3 px-4 py-3.5 sm:grid-cols-[20px_minmax(0,1fr)_auto]">
          <CircleX aria-hidden="true" className="mt-0.5 size-5 text-bad" />
          <div className="min-w-0">
            <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="font-semibold text-ink [overflow-wrap:anywhere]">{rule.title}</span>
              {rule.items.length > 0 ? (
                <span className="rounded-full border border-bad-line bg-bg px-2 text-xs leading-5 font-semibold text-bad">{plural(rule.items.length + rule.more, "package", "packages")}</span>
              ) : null}
            </p>
            {rule.items.length > 0 ? (
              <ul className="mt-2 flex flex-wrap gap-2">
                {rule.items.map((item) => (
                  <li key={`${item.name}@${item.value}`} className="flex flex-wrap items-baseline gap-x-1.5 rounded-md border border-bad-line bg-bg px-2 py-0.5 text-[12.5px]">
                    <span className="font-semibold text-ink [overflow-wrap:anywhere]">{item.name}</span>
                    {item.value ? <span className={cn(mono, "text-ink-2")}>{item.value}</span> : null}
                  </li>
                ))}
                {rule.more > 0 ? <li className="px-1 py-0.5 text-[12.5px] text-ink-2">{`and ${rule.more.toLocaleString("en-US")} more`}</li> : null}
              </ul>
            ) : null}
            {rule.lines ? (
              <ul className="mt-2 flex list-disc flex-col gap-1 pl-5 text-sm text-ink">
                {rule.lines.map((line) => (
                  <li key={line} className="[overflow-wrap:anywhere]">
                    {line}
                  </li>
                ))}
              </ul>
            ) : null}
            <p className="mt-2 text-sm text-ink-2">{rule.recovery}</p>
          </div>
          {index === last ? (
            <Button type="button" variant="outline" className="justify-self-start" onClick={onReplace}>
              <FileUp aria-hidden="true" />
              Replace files
            </Button>
          ) : null}
        </div>
      ))}
    </div>
  )
}

function PackageLine({ pkg }: { pkg: PipPackage }) {
  return (
    <p className="flex flex-wrap items-baseline gap-x-1.5">
      <span data-reason-name className="font-semibold text-ink [overflow-wrap:anywhere]">
        {pipName(pkg)}
      </span>
      <span className={cn(mono, "text-ink-2")}>{pkg.version}</span>
    </p>
  )
}

/** The known CVEs a changed pin fixed since the previous crossing. */
function fixedSince(pkg: PipPackage) {
  const now = new Set(pkg.cves.map((cve) => cve.id))
  return (pkg.previous?.cves ?? []).filter((cve) => !now.has(cve.id))
}

/** A row's counts: what a changed pin fixed, else what the package keeps. */
function rowVector(kind: PipGroupKey, pkg: PipPackage): number[] {
  return pipVector(kind === "changed" ? fixedSince(pkg) : pkg.cves)
}

const GROUPS: Record<"changed" | "added" | "fix" | "unchanged" | "packages", { icon: typeof Minus; one: string; many: string; words: string }> = {
  changed: { icon: ArrowUpRight, one: "pin", many: "pins", words: "changed" },
  added: { icon: Plus, one: "package", many: "packages", words: "added" },
  fix: { icon: Shield, one: "package", many: "packages", words: "with a fix in a newer release" },
  unchanged: { icon: Minus, one: "package", many: "packages", words: "unchanged" },
  packages: { icon: Package, one: "package", many: "packages", words: "" },
}

interface GroupProps {
  kind: PipGroupKey
  first: boolean
  packages: PipPackage[]
  open: boolean
  onToggle: () => void
  /** The package whose row explains severities, when this group holds the first one. */
  severityAt?: string
  explainWheel: boolean
}

function Group({ kind, first, packages, open, onToggle, severityAt, explainWheel }: GroupProps) {
  const [all, setAll] = useState(false)
  const look = GROUPS[kind as keyof typeof GROUPS]
  const Icon = look.icon
  const fixed = kind === "changed" ? total(pipVector(packages.flatMap(fixedSince))) : 0
  const left = kind === "fix" ? pipVector(packages.flatMap((pkg) => pkg.cves)) : undefined
  const rows = all ? packages : packages.slice(0, FIRST_ROWS)
  const th = "py-2 pr-3 text-left text-xs font-semibold text-muted"
  let summary: ReactNode = <span className="ml-auto" />
  if (kind === "changed" && fixed > 0) {
    summary = (
      <span className="ml-auto text-[13px] text-muted">
        <span className="figure text-ink">{fixed.toLocaleString("en-US")}</span> {fixed === 1 ? "known CVE fixed" : "known CVEs fixed"}
      </span>
    )
  } else if (left && total(left) > 0) {
    summary = (
      <span className="ml-auto inline-flex items-center gap-1.5 text-[13px] text-muted">
        <SeverityCounts vector={left} /> left
      </span>
    )
  }

  return (
    <div data-group={kind} className={cn(!first && "border-t border-rule")}>
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className="flex min-h-14 w-full min-w-0 flex-wrap items-center gap-x-3 gap-y-0.5 px-4 py-2 text-left transition-colors duration-150 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
      >
        <Icon aria-hidden="true" className="size-4 flex-none text-ink-2" />
        <span className="text-[15px] text-ink-2">
          <span className="figure text-ink">{plural(packages.length, look.one, look.many)}</span>
          {look.words ? ` ${look.words}` : ""}
        </span>
        {summary}
        <ChevronDown aria-hidden="true" className={cn("size-4 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", !open && "-rotate-90")} />
      </button>
      {open ? (
        <div className="animate-fade overflow-x-auto px-4 pb-3">
          <table className="w-full min-w-[34rem] text-[13px]">
            <thead>
              <tr className="border-b border-rule">
                <th scope="col" className={th}>Package</th>
                <th scope="col" className={th}>Version</th>
                <th scope="col" className={th}>Pinned in</th>
                <th scope="col" className={th}>{kind === "changed" ? "Known CVEs fixed" : "Known CVEs"}</th>
                <th scope="col" className={cn(th, "pr-0")}>
                  <span className="inline-flex items-center gap-1">
                    Wheel
                    {explainWheel ? <Term id="wheel" /> : null}
                  </span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((pkg) => {
                const vector = rowVector(kind, pkg)
                const fixes = kind === "changed" ? [] : sortVersions([...new Set(pkg.cves.flatMap((cve) => cve.fixedVersions.filter((v) => v.trim() !== "")))])
                return (
                  <tr key={pkg.name} className="border-b border-rule last:border-b-0">
                    <td className="py-2 pr-3 align-top font-medium text-ink [overflow-wrap:anywhere]">{pipName(pkg)}</td>
                    <td className="py-2 pr-3 align-top">
                      {kind === "changed" && pkg.previous ? <VersionChange before={pkg.previous.version} after={pkg.version} /> : <span className={cn(mono, "text-ink-2")}>{pkg.version}</span>}
                    </td>
                    <td className="py-2 pr-3 align-top">
                      <PinnedIn pkg={pkg} stacked className="text-ink-2" />
                    </td>
                    <td className="py-2 pr-3 align-top">
                      <span className="inline-flex flex-wrap items-center gap-x-1">
                        <SeverityCounts vector={vector} />
                        {severityAt === pkg.name ? <Term id="severity" /> : null}
                      </span>
                      {fixes.length > 0 ? (
                        <span className="mt-0.5 block text-xs text-muted [overflow-wrap:anywhere]">
                          fixed in <strong className={cn(mono, "font-semibold text-ink")}>{fixes.join(", ")}</strong>
                        </span>
                      ) : null}
                    </td>
                    <td className={cn("py-2 align-top text-ink-2", mono)}>{pkg.wheel ? wheelPlatform(pkg.wheel.file) : "none"}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          {packages.length > FIRST_ROWS && !all ? (
            <Button type="button" variant="ghost" className="mt-2" onClick={() => setAll(true)}>
              {`Show all ${plural(packages.length, look.one, look.many)}`}
            </Button>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

const PIN_GROUPS: Record<"updated" | "kept" | "unchanged", { icon: typeof Minus; words: (n: number) => string }> = {
  updated: { icon: ArrowUpRight, words: () => "updated" },
  kept: { icon: Pause, words: (n) => (n === 1 ? "kept on its major" : "kept on their major") },
  unchanged: { icon: Minus, words: () => "unchanged" },
}

const known = (n: number) => (
  <>
    <span className="figure text-ink">{n.toLocaleString("en-US")}</span> {n === 1 ? "known CVE" : "known CVEs"}
  </>
)

interface PinChoice {
  /** A ranked pin's versions, absent for a pin with none newer. */
  versions: (name: string) => PinVersions | undefined
  /** The developer's picks that differ from the proposal. */
  chosen: Record<string, string>
  /** The pins uv names in the cause of a chosen set that does not resolve. */
  marked: Set<string>
  onJump: (name: string) => void
  onChoose: (name: string, version: string) => void
}

/**
 * A ranked analysis's groups: the pins updated (open), kept on their major, unchanged, each with the known
 * CVEs it fixes or leaves, then the packages the chosen set pulls in. A pin's versions stay open when a
 * pick moves it to another group, and that group opens with it.
 */
function PinGroups({ groups, explainSeverity, explainJump, ...choice }: { groups: ReturnType<typeof pinGroups>; explainSeverity: boolean; explainJump: boolean } & PinChoice) {
  const [open, setOpen] = useState<Set<string>>(new Set(["updated"]))
  const [openPins, setOpenPins] = useState<Set<string>>(new Set())
  const isOpen = (kind: "updated" | "kept" | "unchanged") => open.has(kind) || groups[kind].some((row) => openPins.has(row.name))
  const toggle = (kind: "updated" | "kept" | "unchanged") => {
    const closing = isOpen(kind)
    setOpen((was) => {
      const next = new Set(was)
      if (closing) next.delete(kind)
      else next.add(kind)
      return next
    })
    if (closing) setOpenPins((was) => new Set([...was].filter((name) => !groups[kind].some((row) => row.name === name))))
  }
  const togglePin = (name: string) =>
    setOpenPins((was) => {
      const next = new Set(was)
      if (next.has(name)) next.delete(name)
      else next.add(name)
      return next
    })
  const severityAt = explainSeverity ? groups.updated.find((row) => total(row.fixed) > 0)?.name : undefined
  const changed = groups.pulledIn.filter((row) => row.from !== undefined).length
  const pulledCves = total(groups.pulledIn.flatMap((row) => row.cves))
  const [pulledOpen, setPulledOpen] = useState(false)
  const [pulledAll, setPulledAll] = useState(false)
  const pulled = pulledAll ? groups.pulledIn : groups.pulledIn.slice(0, PULLED_FIRST)
  const th = "py-2 pr-3 text-left text-xs font-semibold text-muted"
  return (
    <div className="overflow-hidden rounded-xl border border-rule bg-bg">
      {(["updated", "kept", "unchanged"] as const).map((kind, index) => (
        <PinGroup
          key={kind}
          kind={kind}
          first={index === 0}
          rows={groups[kind]}
          open={isOpen(kind)}
          onToggle={() => toggle(kind)}
          severityAt={severityAt}
          explainJump={kind === "kept" && explainJump}
          openPins={openPins}
          onTogglePin={togglePin}
          {...choice}
        />
      ))}
      <div data-group="pulled-in" className="border-t border-rule">
        <button
          type="button"
          aria-expanded={pulledOpen}
          onClick={() => setPulledOpen((was) => !was)}
          className="flex min-h-14 w-full flex-wrap items-center gap-x-3 gap-y-0.5 px-4 py-2 text-left transition-colors duration-150 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
        >
          <CornerDownRight aria-hidden="true" className="size-4 flex-none text-ink-2" />
          <span className="text-[15px] text-ink-2">
            <span className="figure text-ink">{plural(groups.pulledIn.length, "package", "packages")}</span> pulled in
          </span>
          <span className="ml-auto text-[13px] text-muted">
            <span className="figure text-ink">{changed.toLocaleString("en-US")}</span> changed · {known(pulledCves)}
          </span>
          <ChevronDown aria-hidden="true" className={cn("size-4 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", !pulledOpen && "-rotate-90")} />
        </button>
        {pulledOpen && pulled.length > 0 ? (
          <div className="animate-fade overflow-x-auto px-4 pb-3">
            <table aria-label="Packages pulled in" className="w-full min-w-[34rem] text-[13px]">
              <thead>
                <tr className="border-b border-rule">
                  <th scope="col" className={th}>Package</th>
                  <th scope="col" className={cn(th, "min-w-44")}>Version</th>
                  <th scope="col" className={cn(th, "pr-0")}>Known CVEs</th>
                </tr>
              </thead>
              <tbody>
                {pulled.map((row) => (
                  <tr key={row.name} className="border-b border-rule last:border-b-0">
                    <td className="py-2 pr-3 align-top">
                      <span data-pulled-name className="block font-medium text-ink [overflow-wrap:anywhere]">{row.name}</span>
                      {row.via ? <span className="block text-xs text-muted [overflow-wrap:anywhere]">{`via ${row.via}`}</span> : null}
                    </td>
                    <td className="py-2 pr-3 align-top">{row.from ? <VersionChange before={row.from} after={row.to} /> : <span className={cn(mono, "text-ink-2")}>{row.to}</span>}</td>
                    <td className="py-2 align-top">{total(row.cves) === 0 ? <span className="figure text-ink-2">0</span> : <SeverityCounts vector={row.cves} />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {groups.pulledIn.length > PULLED_FIRST && !pulledAll ? (
              <Button type="button" variant="ghost" className="mt-2" aria-expanded={false} onClick={() => setPulledAll(true)}>
                {`Show all ${plural(groups.pulledIn.length, "package", "packages")}`}
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  )
}

interface PinGroupProps {
  kind: "updated" | "kept" | "unchanged"
  first: boolean
  rows: PinRow[]
  open: boolean
  onToggle: () => void
  /** The pin whose row explains severities. */
  severityAt?: string
  explainJump: boolean
  openPins: Set<string>
  onTogglePin: (name: string) => void
}

/** The developer's pick under a row's version, when it differs from the proposal. */
function PinGroup({ kind, first, rows, open, onToggle, severityAt, explainJump, openPins, onTogglePin, versions, chosen, marked, onChoose, onJump }: PinGroupProps & PinChoice) {
  const [all, setAll] = useState(false)
  const look = PIN_GROUPS[kind]
  const Icon = look.icon
  const fixed = total(rows.flatMap((row) => row.fixed))
  const left = [0, 1, 2, 3, 4].map((i) => rows.reduce((sum, row) => sum + (row.left[i] ?? 0), 0))
  const shownRows = all ? rows : rows.filter((row, i) => i < FIRST_ROWS || openPins.has(row.name))
  const th = "py-2 pr-3 text-left text-xs font-semibold text-muted"
  const columns = kind === "updated" ? 5 : 3
  const summary =
    kind === "updated" ? (
      <>
        {known(fixed)} fixed
      </>
    ) : kind === "kept" && total(left) > 0 ? (
      <span className="inline-flex flex-wrap items-center gap-x-1.5">
        <SeverityCounts vector={left} /> left
      </span>
    ) : kind === "kept" ? (
      <>
        {known(0)} left
      </>
    ) : (
      known(total(left))
    )

  return (
    <div data-group={kind} className={cn(!first && "border-t border-rule")}>
      <div className="flex items-center pr-2">
        <button
          type="button"
          aria-expanded={open}
          onClick={onToggle}
          className="flex min-h-14 min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-0.5 px-4 py-2 text-left transition-colors duration-150 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
        >
          <Icon aria-hidden="true" className="size-4 flex-none text-ink-2" />
          <span className="text-[15px] text-ink-2">
            <span className="figure text-ink">{plural(rows.length, "pin", "pins")}</span> {look.words(rows.length)}
          </span>
          <span className="ml-auto text-[13px] text-muted">{summary}</span>
          <ChevronDown aria-hidden="true" className={cn("size-4 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", !open && "-rotate-90")} />
        </button>
        {explainJump ? <Term id="major-jump" /> : null}
      </div>
      {open && rows.length > 0 ? (
        <div className="animate-fade overflow-x-auto px-4 pb-3">
          <table className="w-full min-w-[34rem] text-[13px]">
            <thead>
              <tr className="border-b border-rule">
                <th scope="col" className={th}>Package</th>
                {/* Two calendar versions, 2023.7.22 → 2024.7.4, hold on one line. */}
                <th scope="col" className={cn(th, "min-w-44")}>{kind === "kept" ? "Kept to next major" : "Version"}</th>
                <th scope="col" className={th}>{kind === "updated" ? "Known CVEs fixed" : "Known CVEs"}</th>
                {kind === "updated" ? <th scope="col" className={th}>Left</th> : null}
                {kind === "updated" ? <th scope="col" className={cn(th, "pr-0")}>Release age</th> : null}
              </tr>
            </thead>
            <tbody>
              {shownRows.map((row) => {
                const explain = severityAt === row.name ? <Term id="severity" /> : null
                const fixedIn = row.fixedIn ? (
                  <span className="mt-0.5 block text-xs text-muted whitespace-nowrap">
                    fixed in <strong className={cn(mono, "font-semibold text-ink")}>{row.fixedIn}</strong>
                  </span>
                ) : null
                const shown = row.declared ?? row.name
                const list = versions(row.name)
                const opened = list !== undefined && openPins.has(row.name)
                const chevron = list ? (
                  <Button type="button" variant="ghost" size="icon" className="-mt-1.5 -mr-1 flex-none text-muted" aria-expanded={opened} aria-label={`Versions of ${shown}`} onClick={() => onTogglePin(row.name)}>
                    {opened ? <ChevronDown aria-hidden="true" /> : <ChevronRight aria-hidden="true" />}
                  </Button>
                ) : null
                const mine = chosen[row.name] !== undefined && chosen[row.name] !== row.from
                return (
                  <Fragment key={row.name}>
                    <tr className={cn("border-b border-rule", opened ? "border-b-0" : "last:border-b-0")}>
                      <td className="py-2 pr-3 align-top">
                        <span className="block font-medium text-ink [overflow-wrap:anywhere]">{shown}</span>
                        {row.places.map((place) => (
                          <span key={place} title={place} className="block max-w-full truncate text-xs text-muted">
                            {place}
                          </span>
                        ))}
                      </td>
                      <td className="py-2 pr-3 align-top">
                        {kind === "unchanged" ? <span className={cn(mono, "text-ink-2")}>{row.from}</span> : <VersionChange before={row.from} after={kind === "kept" ? (row.jump ?? row.to) : row.to} />}
                        {mine ? <YourChoice /> : null}
                        {marked.has(row.name) ? (
                          <span className="mt-0.5 flex w-max items-center gap-1 text-xs font-medium text-bad">
                            <CircleX aria-hidden="true" className="size-3.5 flex-none" />
                            Does not resolve
                          </span>
                        ) : null}
                      </td>
                      <td className="py-2 pr-3 align-top">
                        <span className="flex items-start justify-between gap-2">
                          <span>
                            <span className="inline-flex flex-wrap items-center gap-x-1">
                              <SeverityCounts vector={kind === "updated" ? row.fixed : row.left} />
                              {explain}
                            </span>
                            {kind === "updated" ? null : fixedIn}
                          </span>
                          {kind === "updated" ? null : chevron}
                        </span>
                      </td>
                      {kind === "updated" ? (
                        <td className="py-2 pr-3 align-top">
                          <SeverityCounts vector={row.left} />
                          {fixedIn}
                        </td>
                      ) : null}
                      {kind === "updated" ? (
                        <td className="py-2 align-top">
                          <span className="flex items-start justify-between gap-2 text-ink-2">
                            <span className="whitespace-nowrap">{row.age ?? "no date"}</span>
                            {chevron}
                          </span>
                        </td>
                      ) : null}
                    </tr>
                    {opened ? (
                      <tr className="border-b border-rule-2 last:border-b-0">
                        <td colSpan={columns} className="p-0">
                          <VersionList pin={shown} options={list.options} jump={list.jump} chosen={row.to} onChoose={(version) => onChoose(row.name, version)} onJump={list.jump ? () => onJump(row.name) : undefined} counted={COUNTED} />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
          {rows.length > FIRST_ROWS && !all ? (
            <Button type="button" variant="ghost" className="mt-2" onClick={() => setAll(true)}>
              {`Show all ${plural(rows.length, "pin", "pins")}`}
            </Button>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}
