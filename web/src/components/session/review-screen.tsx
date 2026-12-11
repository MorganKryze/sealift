import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowRight, ArrowUpRight, ChevronDown, ChevronRight, Info, LoaderCircle, Lock, Minus, Pause } from "lucide-react"
import { Fragment, useEffect, useId, useRef, useState, type ReactNode } from "react"

import { useNavigate } from "@tanstack/react-router"

import { ApiError, ProblemError } from "@/api/client"
import { checkReview, getProjectManifest, queueAnalysis, queueExport, type Analysis, type DependencyResult, type ExportRequest, type PinChoice, type PinRequest, type Project, type ReasonNeed } from "@/api/projects"
import { ProblemNotice } from "@/components/problem-notice"
import { ToolsWaitNotice } from "@/components/tools-wait-notice"
import { AnalysisWarnings } from "@/components/session/analysis-warnings"
import { ReadySummary } from "@/components/session/ready-summary"
import { MissingRows, ReasonsBlock, RefusedRows } from "@/components/session/reasons-block"
import { signalDecision } from "@/components/session/signals-band"
import { AddDecidePanel, DecidePanel, JumpPanel, SeverityCounts, SignalDecidePanel, VersionChange, releaseAge, signalledOf } from "@/components/session/review-panels"
import { VersionList, YourChoice } from "@/components/session/version-list"
import { StepBar, type StepId } from "@/components/step-bar"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { useReasons, useSelection } from "@/hooks/use-selection"
import { useSettled } from "@/hooks/use-settled"
import { askWhileToolsMissing, toolsMissing, useToolsWait } from "@/hooks/use-tools-wait"
import { needGroups, needKey, reasonsFor } from "@/lib/addReview"
import { exportSelection, askedSelection, latestExportAt, pickedFrom } from "@/lib/exportSelection"
import { parseManifestPreview } from "@/lib/manifestPreview"
import { pinReasons, reasonKey, reasonProblem, reasonsToSend, requiredReasons } from "@/lib/requiredReasons"
import { afterVectorOf, cveFix, cvesOf, familyOf, groupDependencies, npmJump, npmOptions, pickedOf, type ReviewGroupKey } from "@/lib/reviewGroups"
import { sessionSteps } from "@/lib/sessionSteps"
import { cn } from "@/lib/utils"

interface ReviewScreenProps {
  project: Project
  analysis: Analysis
  onNavigateStep: (step: StepId) => void
}

const plural = (n: number, one: string, many: string) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`
const total = (vector: number[]) => vector.reduce((sum, n) => sum + n, 0)
const minus = (a: number[], b: number[]) => a.map((n, i) => Math.max(0, n - (b[i] ?? 0)))

function andList(items: string[]): string {
  return items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`
}

type Opened = { kind: "decide" | "jump" | "missing" | "signal"; name: string }

/** How long the page waits after a change before it asks the check again. */
const SETTLE_MS = 250

export function ReviewScreen({ project, analysis, onNavigateStep }: ReviewScreenProps) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const selection = useSelection(analysis.id, latestExportAt(project.exports, analysis.id))
  const reasons = useReasons(analysis.id)
  const [open, setOpen] = useState<Set<ReviewGroupKey>>(new Set())
  // The dependencies whose versions are open in place; a pick that moves one to another group opens that group.
  const [openRows, setOpenRows] = useState<Set<string>>(new Set())
  const [opened, setOpened] = useState<Opened | null>(null)
  const [focusAfter, setFocusAfter] = useState<string | null>(null)
  const causeId = useId()

  const result = analysis.result
  const dependencies = result?.dependencies ?? []
  const families = result?.families ?? []

  // Decide names a dev dependency, which only the stored package.json says.
  const manifestQuery = useQuery({
    queryKey: ["project", project.id, "manifest"],
    queryFn: () => getProjectManifest(project.id),
    enabled: opened?.kind === "decide",
    staleTime: Infinity,
  })

  // Set to the picks a stopped export of this analysis was asked for, unless the tab's picks came after it, or else
  // seeded from the proposal, so a first Seal sends them untouched; re-runs when the analysis changes under
  // the same mounted screen, and when a stopped export's record arrives after it, as a cancel sends the page
  // back before the project reads again.
  const askedFor = askedSelection(project.exports, analysis.id)
  useEffect(() => {
    if (askedFor) {
      selection.adopt(askedFor, pickedFrom(dependencies, askedFor.selection))
      return
    }
    const defaults: Record<string, string[]> = {}
    for (const dependency of dependencies) {
      if (dependency.best) {
        defaults[dependency.name] = [dependency.best]
      }
    }
    selection.seedDefaults(defaults)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [analysis.id, dependencies, askedFor?.createdAt])

  // A recorded jump moves its row into the reasons block: its new action takes the focus the old row held.
  useEffect(() => {
    if (focusAfter === null) return
    const timer = setTimeout(() => {
      document.querySelector<HTMLElement>(`[data-reason-action="${CSS.escape(focusAfter)}"]`)?.focus()
      setFocusAfter(null)
    }, 0)
    return () => clearTimeout(timer)
  }, [focusAfter])

  const toExport = exportSelection(dependencies, selection.selection)
  const needed = result ? requiredReasons(result, toExport) : []
  const waiting = needed.filter((n) => {
    const text = reasons.reasons[reasonKey(n)] ?? ""
    return text.trim() === "" || reasonProblem(text) !== undefined
  })

  // The export's own check answers what a left-out dependency needs; the last answer stays until the
  // next one comes, so its needs shape the next request.
  const [lastNeeds, setLastNeeds] = useState<ReasonNeed[]>([])
  const missingNeeds = lastNeeds.filter((n) => n.kind === "missing")
  const missingReasons = reasonsFor(missingNeeds, reasons.reasons)
  // A signal's need, its group included, comes from the check alone: the page counts none of its own.
  const signalNeeds = lastNeeds.filter((n) => n.kind === "signal")
  const signalReasons = reasonsFor(signalNeeds, reasons.reasons)
  const request: ExportRequest = {
    selection: toExport,
    includeProject: false,
    reasons: [...reasonsToSend(needed, reasons.reasons).filter((r) => r.text !== ""), ...missingReasons, ...signalReasons, ...(result ? pinReasons(result) : [])],
  }
  const asked = JSON.stringify(request)
  const settled = useSettled(asked, SETTLE_MS)
  const check = useQuery({
    queryKey: ["review-check", project.id, analysis.id, settled],
    queryFn: ({ signal }) => checkReview(project.id, analysis.id, JSON.parse(settled) as ExportRequest, signal),
    placeholderData: keepPreviousData,
    staleTime: Infinity,
    enabled: Boolean(result),
    // The tools turn ready on their own, so the page asks again until the answer changes.
    refetchInterval: askWhileToolsMissing,
  })
  const heading = useRef<HTMLHeadingElement>(null)
  const toolsWait = useToolsWait(check, heading)
  const answer = check.data
  if (answer && answer.needs !== lastNeeds) setLastNeeds(answer.needs)
  // Seal reads only the answer to the request as it stands.
  const current = !check.isError && !check.isPlaceholderData && !check.isFetching && settled === asked ? answer : undefined

  const sealMutation = useMutation({
    mutationFn: () => queueExport(project.id, analysis.id, request),
    onSuccess: (created) => {
      queryClient.setQueryData(["project", project.id], (prev: Project | undefined) =>
        prev ? { ...prev, exports: [...(prev.exports ?? []), created] } : prev,
      )
      onNavigateStep("export")
    },
    // The check answered before the tools went missing: drop it so the page waits with them.
    onError: (error) => {
      if (toolsMissing(error)) void queryClient.invalidateQueries({ queryKey: ["review-check", project.id, analysis.id] })
    },
  })
  // A new analysis of the project that holds a hidden dependency at the version Pin offers; the crossing opens on it.
  const pin = useMutation({
    mutationFn: (request: PinRequest) => queueAnalysis(project.id, analysis.id, undefined, [request]),
    onSuccess: async (created) => {
      await queryClient.invalidateQueries({ queryKey: ["project", project.id] })
      void navigate({ to: "/crossings/$projectId", params: { projectId: project.id }, search: { analysis: created.id } })
    },
  })
  const pinError = pin.error instanceof ApiError ? pin.error : null

  const sealError = sealMutation.error instanceof ProblemError ? sealMutation.error : null
  // internal/api answers a selection whose reasons fall short with this title and one problem per line of its detail.
  const refusal =
    sealError?.status === 400 && sealError.problem?.title === "invalid export reasons" ? (sealError.problem.detail ?? undefined) : undefined

  const steps = sessionSteps({ project, analysis, current: "review", onNavigate: onNavigateStep })

  if (!result) {
    return (
      <div className="animate-enter mx-auto flex w-full max-w-190 flex-1 flex-col px-5 py-9">
        <StepBar steps={steps} />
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

  const picked = (dependency: DependencyResult) => pickedOf(dependency, selection.selection[dependency.name])
  const groups = groupDependencies(dependencies, selection.selection, families)
  const isOpen = (key: ReviewGroupKey) => open.has(key) || groups[key].some((d) => openRows.has(d.name))
  const departs = dependencies.some((d) => picked(d) !== (d.best || d.current))
  // The combined check measured the proposal only; any other selection sums each package's own scan.
  const checkedTogether = !departs && result.after !== undefined
  const after = checkedTogether && result.after ? result.after : afterVectorOf(dependencies, picked)
  const missingWaiting = missingNeeds.filter((n) => !n.covered).map((n) => n.dependencies[0])
  const signalWaiting = needGroups(signalNeeds).filter((g) => !g.covered).length
  const refusals = answer?.refusals ?? []
  const ready = waiting.length === 0 && missingWaiting.length === 0 && signalWaiting === 0 && refusals.length === 0
  const changed = Object.keys(toExport).length
  const reasonsWaiting = waiting.length + missingWaiting.length + signalWaiting
  const things = reasonsWaiting + refusals.length
  // A result written before signals were read keeps its old publisher note; a newer one shows the band instead.
  const oldNotes = result.signals === undefined && result.signalsChecked === undefined

  const hasCveBand = needed.some((n) => n.kind === "cve-without-fix")
  const hasJumpBand = needed.some((n) => n.kind === "major-jump")
  // The severity's explanation goes to the first row on screen that shows severities, when neither Ready's head nor
  // a reason row shows them first.
  const severityRow = ready || hasCveBand
    ? undefined
    : (["updated", "kept", "unchanged"] as const)
        .filter((key) => isOpen(key))
        .flatMap((key) => groups[key].map((d) => ({ key, d })))
        .find(({ key, d }) => total(rowVectors(key, d, picked(d)).flat()) > 0)

  // The server refuses an export that selects no version, so a recorded reason alone leaves nothing to seal.
  const title = toolsWait ? "This instance is still preparing its tools" :
    !answer && (result.without?.length ?? 0) > 0
      ? "Checking the review"
      : ready
        ? changed === 0
          ? "Nothing to seal"
          : "Ready to seal"
        : things === 1
          ? "One thing needs you"
          : `${plural(things, "thing", "things")} need you`
  const names = [...missingWaiting, ...waiting.map((n) => n.label)]
  const cause = toolsWait ? "Opens once its tools are ready." :
    refusals.length > 0
      ? refusals.join(" ")
      : signalWaiting > 0
      ? `Opens once ${plural(reasonsWaiting, "package has", "packages have")} a reason.`
      : names.length > 0
      ? `Opens once ${andList(names)} ${names.length === 1 ? "has" : "have"} a reason.`
      : changed === 0
        ? "Opens once a package changes version."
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

  function toggle(key: ReviewGroupKey) {
    const closing = isOpen(key)
    setOpen((was) => {
      const next = new Set(was)
      if (closing) next.delete(key)
      else next.add(key)
      return next
    })
    if (closing) setOpenRows((was) => new Set([...was].filter((name) => !groups[key].some((d) => d.name === name))))
  }

  function toggleRow(name: string) {
    setOpenRows((was) => {
      const next = new Set(was)
      if (next.has(name)) next.delete(name)
      else next.add(name)
      return next
    })
  }

  const openedDependency = opened ? dependencies.find((d) => d.name === opened.name) : undefined
  const membersOf = (dependency: DependencyResult) => {
    const family =
      familyOf(dependency, families) ??
      (dependency.family ? { name: dependency.family, members: dependencies.filter((d) => d.family === dependency.family).map((d) => d.name) } : undefined)
    return { family, members: family ? dependencies.filter((d) => family.members.includes(d.name)) : [dependency] }
  }
  const dev = (() => {
    if (!manifestQuery.data || !openedDependency) return false
    try {
      return parseManifestPreview(manifestQuery.data, project.name).dependencies.some((d) => d.name === openedDependency.name && d.kind === "dev")
    } catch {
      return false
    }
  })()

  return (
    <div className="animate-enter mx-auto flex w-full max-w-190 flex-1 flex-col px-5 py-9">
      <StepBar steps={steps} />

      <div className={ready ? "mb-1" : "mb-5"}>
        <h1 ref={heading} tabIndex={-1} className="text-[28px] font-bold tracking-tight text-ink outline-none">{title}</h1>
        {toolsWait ? <ToolsWaitNotice problem={toolsWait.problem} className="mt-3" /> : null}
        {ready ? null : (
          <p data-known-cves className="mt-1 flex flex-wrap items-center gap-x-1.5 text-[15px] text-muted">
            <span>Known CVEs</span>{" "}
            <span className="figure text-ink-2">{total(result.before).toLocaleString("en-US")}</span>
            <ArrowRight aria-hidden="true" className="size-3.5" />
            <span className="sr-only"> to </span>
            <span className="figure text-ink">{total(after).toLocaleString("en-US")}</span>
            {hasCveBand ? null : <Term id="cve" prefer="above" />}
          </p>
        )}
      </div>
      {ready ? <ReadySummary before={result.before} after={after} checkedTogether={checkedTogether} directDependencies={dependencies.length} /> : null}

      <RefusedRows refusals={refusals} />

      <AnalysisWarnings warnings={result.warnings} />

      <MissingRows needs={missingNeeds} without={result.without ?? []} reasons={missingReasons} onDecide={(name) => setOpened({ kind: "missing", name })} />

      <ReasonsBlock
        needed={needed}
        reasons={reasons.reasons}
        result={result}
        refusal={refusal}
        explainCves={!ready}
        onDecide={(name) => setOpened({ kind: "decide", name })}
        onJump={(name) => setOpened({ kind: "jump", name })}
        signals={{ needs: signalNeeds, signalled: result.signals ?? [], reasons: signalReasons, onDecide: (key) => setOpened({ kind: "signal", name: key }) }}
      />

      <PinnedRows pins={result.pins ?? []} />

      {(["updated", "kept", "unchanged"] as const).some((key) => groups[key].length > 0) ? (
        <div className="overflow-hidden rounded-xl border border-rule bg-bg">
          {(["updated", "kept", "unchanged"] as const)
            .filter((key) => groups[key].length > 0)
            .map((key, index) => (
              <Group
                key={key}
                kind={key}
                first={index === 0}
                dependencies={groups[key]}
                picked={picked}
                open={isOpen(key)}
                onToggle={() => toggle(key)}
                openRows={openRows}
                onToggleRow={toggleRow}
                onChoose={(dependency, version) => selection.pick(dependency.name, version, dependency.current)}
                explainJump={key === "kept" && !hasJumpBand}
                oldNotes={oldNotes}
                severityAt={severityRow?.key === key ? severityRow.d.name : undefined}
                onJump={(name) => setOpened({ kind: "jump", name })}
              />
            ))}
        </div>
      ) : null}

      <div className="mt-7 flex flex-wrap items-center justify-end gap-x-4 gap-y-2">
        {cause ? (
          <p id={causeId} className="text-[13px] text-muted [overflow-wrap:anywhere]">
            {cause}
          </p>
        ) : null}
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
      {sealError && refusal === undefined ? <ProblemNotice status={sealError.status} problem={sealError.problem} className="mt-3" /> : null}

      {opened?.kind === "decide" && openedDependency ? (
        <DecidePanel
          dependency={openedDependency}
          version={picked(openedDependency)}
          dev={dev}
          advisories={result.advisories}
          reason={reasons.reasons[`cve-without-fix:${openedDependency.name}`] ?? ""}
          onClose={() => setOpened(null)}
          onRecord={(choice) => {
            if (choice.carry) reasons.setReason(`cve-without-fix:${openedDependency.name}`, choice.reason)
            else selection.pick(openedDependency.name, openedDependency.current, openedDependency.current)
            setOpened(null)
          }}
        />
      ) : null}
      {opened?.kind === "signal"
        ? (() => {
            const item = signalledOf(opened.name, signalNeeds, result.signals ?? [])
            if (item) {
              const dependency = item.direct ? dependencies.find((d) => d.name === item.name) : undefined
              const cves = dependency?.current === item.version ? dependency.cves : dependency?.candidates.find((c) => c.version === item.version)?.cves
              return (
                <SignalDecidePanel
                  item={item}
                  held={dependency?.current}
                  offer={result.pinOffers?.[`${item.name}@${item.version}`]}
                  flow="update"
                  cves={cves}
                  reason={reasons.reasons[opened.name] ?? ""}
                  busy={pin.isPending}
                  notice={pinError ? <ProblemNotice status={pinError.status} problem={pinError.problem} /> : undefined}
                  onClose={() => {
                    pin.reset()
                    setOpened(null)
                  }}
                  onRecord={(choice, text) => {
                    const version = result.pinOffers?.[`${item.name}@${item.version}`]?.version
                    if (choice === "pin" && version) {
                      pin.mutate({ name: item.name, version, reason: text })
                      return
                    }
                    if (choice === "keep" && dependency) selection.pick(dependency.name, dependency.current, dependency.current)
                    if (choice === "carry") reasons.setReason(opened.name, text)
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
                fact={`${opened.name} ${version} is not on ${left?.registry ?? "the registry"}. The archive does not carry it.`}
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
      {opened?.kind === "jump" && openedDependency
        ? (() => {
            const { family, members } = membersOf(openedDependency)
            const label = openedDependency.family || openedDependency.name
            return (
              <JumpPanel
                dependency={openedDependency}
                family={family}
                members={members}
                reason={reasons.reasons[`major-jump:${label}`] ?? ""}
                onClose={() => setOpened(null)}
                onRecord={(choice) => {
                  for (const member of members) {
                    if (choice.jump) {
                      if (member.jump) selection.pick(member.name, member.jump, member.current)
                    } else {
                      const best = member.candidates.find((c) => c.version === member.best)
                      selection.pick(member.name, best && !best.leavesLine ? best.version : member.current, member.current)
                    }
                  }
                  if (choice.jump) {
                    reasons.setReason(`major-jump:${label}`, choice.reason)
                    setFocusAfter(label)
                  }
                  setOpened(null)
                }}
              />
            )
          })()
        : null}
    </div>
  )
}

/** A row's counts: what the change fixes and what the held version keeps. */
function rowVectors(kind: ReviewGroupKey, dependency: DependencyResult, picked: string): [number[], number[]] {
  const held = picked === dependency.current ? dependency.vector : (dependency.candidates.find((c) => c.version === picked)?.vector ?? dependency.vector)
  return kind === "updated" ? [minus(dependency.vector, held), held] : [[0, 0, 0, 0, 0], held]
}

/** The versions that fix what a held version keeps, as its CVEs name them. */
function fixesOf(dependency: DependencyResult, picked: string): string[] {
  return [
    ...new Set(
      cvesOf(dependency, picked).flatMap((cve) => {
        const fix = cveFix(cve)
        return fix.kind === "fixed-in" ? [fix.versions] : []
      }),
    ),
  ]
}

const GROUPS: Record<Exclude<ReviewGroupKey, "reasons">, { icon: typeof Minus; words: string }> = {
  updated: { icon: ArrowUpRight, words: "updated" },
  kept: { icon: Pause, words: "kept on their major" },
  unchanged: { icon: Minus, words: "unchanged" },
}

interface GroupProps {
  kind: Exclude<ReviewGroupKey, "reasons">
  first: boolean
  dependencies: DependencyResult[]
  picked: (dependency: DependencyResult) => string
  open: boolean
  onToggle: () => void
  explainJump: boolean
  /** Whether rows show the old publisher note, for a result written before signals were read. */
  oldNotes: boolean
  /** The dependency whose row explains severities, when this group holds the first one. */
  severityAt?: string
  onJump: (name: string) => void
  /** The dependencies whose versions are open in place under their row. */
  openRows: Set<string>
  onToggleRow: (name: string) => void
  onChoose: (dependency: DependencyResult, version: string) => void
}

function Group({ kind, first, dependencies, picked, open, onToggle, explainJump, oldNotes, severityAt, onJump, openRows, onToggleRow, onChoose }: GroupProps) {
  const look = GROUPS[kind]
  const Icon = look.icon
  const vectors = dependencies.map((d) => rowVectors(kind, d, picked(d)))
  const fixed = total(vectors.flatMap(([f]) => f))
  const left = total(vectors.flatMap(([, l]) => l))
  const summary =
    kind === "updated" ? { n: fixed, words: fixed === 1 ? "known CVE fixed" : "known CVEs fixed" } : kind === "kept" && left > 0 ? { n: left, words: left === 1 ? "known CVE left" : "known CVEs left" } : undefined
  const th = "py-2 pr-3 text-left text-xs font-semibold text-muted"
  const columns = kind === "updated" ? 5 : kind === "kept" ? 4 : 3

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
            <span className="figure text-ink">{plural(dependencies.length, "package", "packages")}</span> {look.words}
          </span>
          {summary ? (
            <span className="ml-auto text-[13px] text-muted">
              <span className="figure text-ink">{summary.n.toLocaleString("en-US")}</span> {summary.words}
            </span>
          ) : <span className="ml-auto" />}
          <ChevronDown aria-hidden="true" className={cn("size-4 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", !open && "-rotate-90")} />
        </button>
        {explainJump ? <Term id="major-jump" /> : null}
      </div>
      {open ? (
        <div className="animate-fade overflow-x-auto px-4 pb-3">
          <table className="w-full min-w-[34rem] text-[13px]">
            <thead>
              <tr className="border-b border-rule">
                <th scope="col" className={th}>Package</th>
                <th scope="col" className={th}>{kind === "kept" ? "Kept to next major" : "Version"}</th>
                <th scope="col" className={th}>{kind === "updated" ? "Known CVEs fixed" : "Known CVEs"}</th>
                {kind === "updated" ? <th scope="col" className={th}>Left</th> : null}
                {kind === "updated" ? <th scope="col" className={th}>Release age</th> : null}
                {kind === "kept" ? <th scope="col" className={cn(th, "pr-0")}><span className="sr-only">Jump</span></th> : null}
              </tr>
            </thead>
            <tbody>
              {dependencies.map((dependency, index) => {
                const version = picked(dependency)
                const [fixedVector, leftVector] = vectors[index]
                const candidate = dependency.candidates.find((c) => c.version === version)
                const notes = oldNotes ? (candidate?.signals ?? []).filter((s) => s.name === "publisher-changed") : []
                const fixes = fixesOf(dependency, version)
                const explain = severityAt === dependency.name ? <Term id="severity" /> : null
                // The unchanged group lists no versions: a row there has no candidate a pick could take.
                const listed = kind !== "unchanged" && dependency.candidates.length > 0
                const rowOpen = listed && openRows.has(dependency.name)
                const chevron = listed ? (
                  <Button type="button" variant="ghost" size="icon" className={cn("-mr-1 flex-none text-muted", kind === "updated" && "-mt-1.5")} aria-expanded={rowOpen} aria-label={`Versions of ${dependency.name}`} onClick={() => onToggleRow(dependency.name)}>
                    {rowOpen ? <ChevronDown aria-hidden="true" /> : <ChevronRight aria-hidden="true" />}
                  </Button>
                ) : null
                const mine = version !== (dependency.best || dependency.current) && version !== dependency.current
                const jump = rowOpen ? npmJump(dependency) : undefined
                return (
                  <Fragment key={dependency.name}>
                    <tr className={cn("border-b border-rule", rowOpen ? "border-b-0" : "last:border-b-0")}>
                      <td className="py-2 pr-3 align-top">
                        <span className="font-medium text-ink [overflow-wrap:anywhere]">{dependency.name}</span>
                        {notes.map((signal) => (
                          <span key={signal.name} className="mt-0.5 flex items-start gap-1 text-xs text-muted">
                            <Info aria-hidden="true" className="mt-0.5 size-3 flex-none" />
                            <span className="[overflow-wrap:anywhere]">{signal.evidence}</span>
                          </span>
                        ))}
                      </td>
                      <td className="py-2 pr-3 align-top">
                        {kind === "unchanged" ? (
                          <span className="font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none] [overflow-wrap:anywhere]">{dependency.current}</span>
                        ) : (
                          <VersionChange before={dependency.current} after={kind === "kept" ? (dependency.jump ?? version) : version} />
                        )}
                        {mine ? <YourChoice /> : null}
                      </td>
                      <td className="py-2 pr-3 align-top">
                        <span className="inline-flex flex-wrap items-center gap-x-1">
                          <SeverityCounts vector={kind === "updated" ? fixedVector : leftVector} />
                          {kind !== "updated" || total(fixedVector) > 0 ? explain : null}
                        </span>
                        {kind !== "updated" && fixes.length > 0 ? <FixedIn fixes={fixes} /> : null}
                      </td>
                      {kind === "updated" ? (
                        <td className="py-2 pr-3 align-top">
                          <span className="inline-flex flex-wrap items-center gap-x-1">
                            <SeverityCounts vector={leftVector} />
                            {total(fixedVector) > 0 ? null : explain}
                          </span>
                          {fixes.length > 0 ? <FixedIn fixes={fixes} /> : null}
                        </td>
                      ) : null}
                      {kind === "updated" ? (
                        <td className="py-2 align-top">
                          <span className="flex items-start justify-between gap-2 text-ink-2">
                            <span className="whitespace-nowrap">{releaseAge(candidate?.published) ?? "no date"}</span>
                            {chevron}
                          </span>
                        </td>
                      ) : null}
                      {kind === "kept" ? (
                        <td className="py-1 text-right align-top">
                          <span className="flex items-start justify-end gap-2">
                            {/* Open, the row's versions carry the jump under its major's heading, as the mockup draws it. */}
                            {jump ? null : (
                              <Button type="button" variant="outline" size="sm" aria-label={`Jump ${dependency.name}`} onClick={() => onJump(dependency.name)}>
                                <ArrowUpRight aria-hidden="true" />
                                Jump
                              </Button>
                            )}
                            {chevron}
                          </span>
                        </td>
                      ) : null}
                    </tr>
                    {rowOpen ? (
                      <tr className="border-b border-rule-2 last:border-b-0">
                        <td colSpan={columns} className="p-0">
                          <VersionList pin={dependency.name} options={npmOptions(dependency)} jump={jump} chosen={version} onChoose={(v) => onChoose(dependency, v)} onJump={jump ? () => onJump(dependency.name) : undefined} />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  )
}

function FixedIn({ fixes }: { fixes: string[] }): ReactNode {
  return (
    <span className="mt-0.5 block text-xs text-muted [overflow-wrap:anywhere]">
      fixed in <span className="font-mono text-ink-2 [font-variant-ligatures:none]">{fixes.join(", ")}</span>
    </span>
  )
}

/** The hidden dependencies every resolve of this analysis held, each with the reason its pin recorded. */
function PinnedRows({ pins }: { pins: PinChoice[] }) {
  if (pins.length === 0) return null
  return (
    <section aria-label={plural(pins.length, "pinned hidden dependency", "pinned hidden dependencies")} className="mb-3 overflow-hidden rounded-xl border border-rule bg-bg">
      <h2 className="border-b border-rule px-4 py-2.5 text-[13px] font-semibold text-ink">{plural(pins.length, "pinned hidden dependency", "pinned hidden dependencies")}</h2>
      <ul className="flex flex-col">
        {pins.map((p) => (
          <li key={p.name} className="grid gap-1 border-t border-rule px-4 py-2.5 text-[13px] first:border-t-0">
            <p className="flex flex-wrap items-baseline gap-x-2">
              <span className="font-semibold text-ink [overflow-wrap:anywhere]">{p.name}</span>
              <VersionChange before={p.from} after={p.to} />
            </p>
            {p.path?.length ? <p className="text-xs text-muted [overflow-wrap:anywhere]">{`Pulled in by ${p.path.join(" › ")}`}</p> : null}
            <p className="text-ink-2 [overflow-wrap:anywhere]">{p.reason}</p>
          </li>
        ))}
      </ul>
    </section>
  )
}
