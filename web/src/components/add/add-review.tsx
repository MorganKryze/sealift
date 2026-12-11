import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Link, useNavigate } from "@tanstack/react-router"
import { ArrowLeft, ArrowRight, Ban, ChevronDown, CircleAlert, EyeOff, LoaderCircle, Lock, Minus, PackagePlus, PackageX, Pencil, Plug } from "lucide-react"
import { Fragment, useEffect, useId, useRef, useState, type ReactNode } from "react"

import { ProblemError } from "@/api/client"
import { checkReview, queueExport, type Analysis, type AnalysisResult, type ExportRequest, type Project, type ReviewCheck } from "@/api/projects"
import { ProblemNotice } from "@/components/problem-notice"
import { ToolsWaitNotice } from "@/components/tools-wait-notice"
import { AddDecidePanel, CveId, SeverityMark, SignalDecidePanel, releaseAge, severityOf, signalledOf } from "@/components/session/review-panels"
import { SignalsSection, signalDecision } from "@/components/session/signals-band"
import { StepBar, type StepId } from "@/components/step-bar"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { useAskedState, useReasons } from "@/hooks/use-selection"
import { useSettled } from "@/hooks/use-settled"
import { askWhileToolsMissing, toolsMissing, useToolsWait } from "@/hooks/use-tools-wait"
import { addAfter, addSelection, askedRemoved, cvesOf, hiddenBy, nameOf, namedOf, needGroups, peerFact, reasonsFor, refusalWords, refusedNames, sealWaitsFor, vectorOf, type AddedPackage, type NeedGroup } from "@/lib/addReview"
import { askedSelection, latestExportAt } from "@/lib/exportSelection"
import { sessionSteps } from "@/lib/sessionSteps"
import { cn } from "@/lib/utils"

const COLUMNS = ["critical", "high", "medium", "low"] as const
/** Rows a hidden group shows before "Show all". */
const SHOWN = 15
/** How long the page waits after a change before it asks the check again. */
const SETTLE_MS = 250
/** How often the page asks the check again while the instance prepares its tools. */

const plural = (n: number, one: string, many: string) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`
const total = (vector: number[]) => vector.reduce((sum, n) => sum + n, 0)
const sum = (vectors: number[][]) => vectors.reduce((t, v) => t.map((n, i) => n + (v[i] ?? 0)), [0, 0, 0, 0, 0])

const DAY = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" })
const TIME = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" })

function analysedWhen(createdAt: string, now = new Date()): string {
  const at = new Date(createdAt)
  const day = DAY.format(at) === DAY.format(now) && at.getFullYear() === now.getFullYear() ? "today" : DAY.format(at)
  return `${day} at ${TIME.format(at)}`
}

function publisherOf(p: AddedPackage): string {
  if (p.publisher.state === "named") return p.publisher.name ?? "Not available"
  return p.publisher.state === "no-attestation" ? "No attestation" : "Not available"
}

interface AddReviewProps {
  project: Project
  analysis: Analysis
  result: AnalysisResult
  onNavigateStep?: (step: StepId) => void
}

/**
 * The Review step of an add: what needs the developer first, then the known CVEs before and after, then
 * what the add brings. The export's own check answers what the request asks, refuses and signs; the page
 * shows that answer and Seal sends the request it answered.
 */
export function AddReview({ project, analysis, result, onNavigateStep }: AddReviewProps) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const reasons = useReasons(analysis.id)
  // Opened again after a stopped export, Review leaves out what that export left out.
  const [removed, setRemoved] = useAskedState<ReadonlySet<string>>(askedSelection(project.exports, analysis.id), latestExportAt(project.exports, analysis.id), (selection) => askedRemoved(result, selection), () => new Set())
  const [opened, setOpened] = useState<string | null>(null)
  const [open, setOpen] = useState({ added: true, hidden: false })
  const [all, setAll] = useState(false)
  const causeId = useId()

  const pip = project.ecosystem === "pip"
  const alone = analysis.add?.alone ?? false
  // A pip analysis measures no before for the set an add joins.
  const noBefore = alone || pip

  // The last answer stays until the next one comes, so the needs it lists shape the next request.
  const [lastAnswer, setLastAnswer] = useState<ReviewCheck>()
  // The reasons sent are those recorded for the needs the last answer listed, so none covers nothing.
  const request: ExportRequest = { selection: addSelection(result, removed), includeProject: false, reasons: reasonsFor(lastAnswer?.needs ?? [], reasons.reasons) }
  const asked = JSON.stringify(request)
  const settled = useSettled(asked, SETTLE_MS)
  const check = useQuery({
    queryKey: ["review-check", project.id, analysis.id, settled],
    queryFn: ({ signal }) => checkReview(project.id, analysis.id, JSON.parse(settled) as ExportRequest, signal),
    placeholderData: keepPreviousData,
    staleTime: Infinity,
    // The tools turn ready on their own, so the page asks again until the answer changes.
    refetchInterval: askWhileToolsMissing,
  })
  if (check.data && check.data !== lastAnswer) setLastAnswer(check.data)
  const heading = useRef<HTMLHeadingElement>(null)
  const waiting = useToolsWait(check, heading)
  // A new request that meets the wait has no answer of its own, so the needs and lists stay those of the last one.
  const answer = waiting ? lastAnswer : check.data
  // Seal reads only the answer to the request as it stands.
  const current = !check.isError && !check.isPlaceholderData && !check.isFetching && settled === asked ? check.data : undefined

  const signed = answer?.signed ?? { added: [], moves: [], peers: [] }
  const added = namedOf(result, signed)
  const hidden = Object.entries(hiddenBy(result, signed))
  const after = addAfter(result, answer?.signed)
  const groups = needGroups(answer?.needs ?? [])
  const refusals = answer?.refusals ?? []
  const named = added.map((p) => p.name)
  const cause = waiting ? "Opens once its tools are ready." : check.isError ? "Opens once the check answers." : current ? sealWaitsFor(current, named, pip) : "Checking the add."
  const count = refusals.length + groups.filter((g) => !g.covered).length
  const title = waiting ? "This instance is still preparing its tools" : !answer ? "Checking the add" : added.length === 0 ? "Nothing to seal" : count === 0 ? "Ready to seal" : count === 1 ? "One thing needs you" : `${plural(count, "thing", "things")} need you`

  const go = (step: StepId) => {
    if (onNavigateStep) onNavigateStep(step)
    else void navigate({ to: "/crossings/$projectId", params: { projectId: project.id }, search: { analysis: analysis.id } })
  }
  const steps = sessionSteps({ project, analysis, current: "review", onNavigate: go })

  const sealMutation = useMutation({
    mutationFn: (body: ExportRequest) => queueExport(project.id, analysis.id, body),
    onSuccess: (created) => {
      queryClient.setQueryData(["project", project.id], (prev: Project | undefined) => (prev ? { ...prev, exports: [...(prev.exports ?? []), created] } : prev))
      go("export")
    },
    // The check answered before the tools went missing: drop it so the page waits with them.
    onError: (error) => {
      if (toolsMissing(error)) void queryClient.invalidateQueries({ queryKey: ["review-check", project.id, analysis.id] })
    },
  })
  const sealError = sealMutation.error instanceof ProblemError ? sealMutation.error : null
  const sealCause = useRef<HTMLDivElement>(null)
  // On a narrow screen the cause lands under the fixed tab bar: bring it into view and give it focus.
  useEffect(() => {
    if (!sealError) return
    sealCause.current?.focus({ preventScroll: true })
    sealCause.current?.scrollIntoView({ block: "nearest" })
  }, [sealError])

  // A pip export carries the analysis's whole set, so nothing can leave it here.
  const remove = pip ? undefined : (name: string) => setRemoved((was) => new Set([...was, name]))
  const packageOf = (name: string) => [...added, ...hidden.flatMap(([, list]) => list)].find((p) => p.name === name)
  // A CVE need names the package that brings it; the row names the package that carries the CVE.
  const carrierOf = (g: NeedGroup) => {
    const ids = g.needs.flatMap((n) => n.cves ?? [])
    return [...hidden.flatMap(([, list]) => list), ...added].find((p) => p.cves.some((c) => ids.includes(c.id))) ?? packageOf(g.dependencies[0])
  }
  const peerGroups = groups.filter((g) => g.kind === "peer-mismatch")
  const cveGroups = groups.filter((g) => g.kind === "cve-without-fix")
  const otherGroups = groups.filter((g) => g.kind !== "peer-mismatch" && g.kind !== "cve-without-fix" && g.kind !== "signal")
  const peerCount = peerGroups.reduce((n, g) => n + g.needs.length, 0)
  const openIds = new Set(cveGroups.flatMap((g) => g.needs.flatMap((n) => n.cves ?? []))).size
  const peerOf = (dependency: string, peer?: string) => signed.peers.find((p) => p.dependency === dependency && p.peer === peer)
  const acceptingOf = (dependency: string, peer?: string) => result.add?.peers.find((p) => p.dependency === dependency && p.peer === peer)?.accepting
  const factOf = (g: NeedGroup) => {
    const n = g.needs[0]
    const name = g.dependencies.join(", ")
    if (g.kind === "major-jump") return `${name} ${n.from ?? ""} to ${n.version} leaves its major line.`
    if (g.kind === "yanked") return `${name} ${n.version} is yanked.`
    return `${name} ${n.version} needs a reason.`
  }

  const openedGroup = groups.find((g) => g.key === opened)
  const openedSignal = openedGroup?.kind === "signal" ? signalDecision(openedGroup.key, answer?.needs ?? [], result.signals ?? []) : undefined
  const openedItem = openedGroup?.kind === "signal" ? signalledOf(openedGroup.key, answer?.needs ?? [], result.signals ?? []) : undefined
  const openedCarrier = openedGroup
    ? openedGroup.kind === "cve-without-fix"
      ? carrierOf(openedGroup)
      : openedSignal
        ? openedGroup.dependencies.length === 1 ? packageOf(nameOf(openedGroup.dependencies[0])) : undefined
        : packageOf(openedGroup.dependencies[0])
    : undefined
  const openedPeer = openedGroup?.kind === "peer-mismatch" ? openedGroup.needs[0] : undefined

  return (
    <div className="animate-enter mx-auto flex w-full max-w-240 flex-1 flex-col px-5 py-9">
      <StepBar steps={steps} />
      <h1 ref={heading} tabIndex={-1} className="text-[28px] font-bold tracking-tight text-ink outline-none">{title}</h1>
      <p className="mt-1 mb-5 text-[15px] text-muted">
        {`Analysed ${analysedWhen(analysis.createdAt)}`}
        {analysis.trivyDbDate ? (
          <>
            {" against the CVE database of "}
            <span className="font-semibold text-ink">{DAY.format(new Date(analysis.trivyDbDate))}</span>
          </>
        ) : null}
      </p>
      {waiting ? <ToolsWaitNotice problem={waiting.problem} className="mb-5" /> : null}

      {refusals.length + groups.length + (answer?.reasonProblems.length ?? 0) > 0 ? (
        <div data-add-needs className="mb-5 flex flex-col gap-4">
          {refusals.length > 0 ? (
            <section data-add-refused aria-label="Refused" className="tinted-bad overflow-hidden rounded-xl">
              <p className="flex items-center gap-2 px-4 py-2.5 text-[15px] text-ink">
                <Ban aria-hidden="true" className="size-4 flex-none text-bad" />
                <span className="font-semibold text-bad">Refused</span>
                <span className="text-muted">{` · ${plural(refusals.length, "refusal", "refusals")}`}</span>
              </p>
              {refusals.map((r, i) => {
                const names = refusedNames(r, named)
                // A package two refusals name gets its Remove on the first of them.
                const first = names.filter((name) => !refusals.slice(0, i).some((earlier) => refusedNames(earlier, named).includes(name)))
                return (
                  <NeedRow key={r} name={names.join(", ")} version={names.length === 1 ? packageOf(names[0])?.version : undefined} fact={refusalWords(r)}>
                    {remove ? (
                      first.map((name) => (
                        <Button key={name} type="button" variant="outline" onClick={() => remove(name)}>
                          <PackageX aria-hidden="true" />
                          {`Remove ${name}`}
                        </Button>
                      ))
                    ) : (
                      <Button asChild variant="outline">
                        <Link to="/add" search={{ from: analysis.id, ...(alone ? {} : { project: project.id }) }}>
                          <ArrowLeft aria-hidden="true" />
                          Back to Check
                        </Link>
                      </Button>
                    )}
                  </NeedRow>
                )
              })}
            </section>
          ) : null}
          <SignalsSection
            className="mb-0"
            needs={answer?.needs ?? []}
            signalled={result.signals ?? []}
            reasons={request.reasons ?? []}
            total={result.add?.packages.length}
            onDecide={(key) => setOpened(key)}
          />
          {peerGroups.length > 0 ? (
            <section aria-label="Peer conflicts" className="tinted-warn overflow-hidden rounded-xl">
              <p className="flex items-center gap-2 px-4 py-2.5 text-[15px] text-ink-2">
                <Plug aria-hidden="true" className="size-4 flex-none text-warn" />
                <span>
                  <span className="font-semibold text-ink">{plural(peerCount, "peer conflict", "peer conflicts")}</span> in the packages added
                </span>
              </p>
              {peerGroups.map((g) => {
                const name = g.dependencies[0]
                return (
                  <NeedRow
                    key={g.key}
                    name={name}
                    version={g.needs[0].version}
                    sub={g.needs.map((n, i) => (
                      <Fragment key={n.peer}>
                        {`${i > 0 ? ", " : ""}peer ${n.peer} `}
                        <span className="font-mono [font-variant-ligatures:none]">{peerOf(name, n.peer)?.range ?? ""}</span>
                      </Fragment>
                    ))}
                    fact={g.needs.map((n) => (
                      <span key={n.peer} className="block">
                        {`${project.name} has `}
                        <span className="font-mono font-semibold [font-variant-ligatures:none]">{`${n.peer} ${n.peerVersion}`}</span>
                        {`. ${peerFact({ dependency: name, peer: n.peer ?? "", projectVersion: n.peerVersion ?? "", accepting: acceptingOf(name, n.peer) })}`}
                      </span>
                    ))}
                  >
                    <ReasonChip recorded={g.covered} />
                    {remove ? (
                      <Button type="button" variant="outline" aria-label={`Remove ${name}`} onClick={() => remove(name)}>
                        <PackageX aria-hidden="true" />
                        Remove
                      </Button>
                    ) : null}
                    <DecideButton name={name} onClick={() => setOpened(g.key)} />
                  </NeedRow>
                )
              })}
            </section>
          ) : null}
          {cveGroups.length > 0 ? (
            <section aria-label="Known CVEs with no fixed version" className="tinted-warn overflow-hidden rounded-xl">
              <p className="flex items-center gap-2 px-4 py-2.5 text-[15px] text-ink-2">
                <CircleAlert aria-hidden="true" className="size-4 flex-none text-warn" />
                <span>
                  <span className="font-semibold text-ink">{plural(openIds, "known CVE", "known CVEs")}</span>
                  {" with no fixed version, in "}
                  <span className="font-semibold text-ink">{plural(cveGroups.length, "package", "packages")}</span> the add brings
                </span>
              </p>
              {cveGroups.map((g) => {
                const carrier = carrierOf(g)
                const ids = [...new Set(g.needs.flatMap((n) => n.cves ?? []))]
                return (
                  <NeedRow
                    key={g.key}
                    name={carrier?.name ?? g.dependencies[0]}
                    version={carrier?.version ?? g.needs[0].version}
                    sub={carrier?.via ? `via ${carrier.via}` : undefined}
                    fact={
                      <span className="flex flex-wrap gap-x-3 gap-y-1">
                        {cvesOf(result, ids).map((c) => (
                          <span key={c.id} className="inline-flex items-center gap-1.5">
                            <CveId id={c.id} />
                            <SeverityMark severity={severityOf(c)} />
                          </span>
                        ))}
                      </span>
                    }
                  >
                    <ReasonChip recorded={g.covered} />
                    <DecideButton name={carrier?.name ?? g.dependencies[0]} onClick={() => setOpened(g.key)} />
                  </NeedRow>
                )
              })}
            </section>
          ) : null}
          {otherGroups.length > 0 ? (
            <section aria-label="Releases that need a reason" className="tinted-warn overflow-hidden rounded-xl">
              <p className="flex items-center gap-2 px-4 py-2.5 text-[15px] text-ink-2">
                <CircleAlert aria-hidden="true" className="size-4 flex-none text-warn" />
                <span>
                  <span className="font-semibold text-ink">{plural(otherGroups.length, "release", "releases")}</span> that need a reason
                </span>
              </p>
              {otherGroups.map((g) => (
                <NeedRow key={g.key} name={g.dependencies.join(", ")} version={g.needs[0].version} fact={factOf(g)}>
                  <ReasonChip recorded={g.covered} />
                  <DecideButton name={g.dependencies.join(", ")} onClick={() => setOpened(g.key)} />
                </NeedRow>
              ))}
            </section>
          ) : null}
          {answer && answer.reasonProblems.length > 0 ? (
            <section data-reason-problems aria-label="Reasons to fix" className="tinted-bad overflow-hidden rounded-xl px-4 py-2.5">
              <p className="flex items-center gap-2 text-[15px] font-semibold text-bad">
                <Pencil aria-hidden="true" className="size-4 flex-none" />
                Reasons to fix
              </p>
              <ul className="mt-1 text-[13px] text-ink [overflow-wrap:anywhere]">
                {answer.reasonProblems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </section>
          ) : null}
        </div>
      ) : null}

      <div className="relative overflow-x-auto rounded-xl border border-rule bg-bg md:overflow-visible">
        <div data-known-cves className="grid min-w-max grid-cols-[1fr_repeat(4,minmax(5.5rem,auto))] border-b border-rule">
          <div className="px-5 py-4">
            <p className="flex items-center gap-1.5 text-[15px] font-semibold text-ink">
              Known CVEs
              <Term id="cve" />
            </p>
            <p className="mt-1 flex items-center gap-2 text-[40px] leading-none">
              {noBefore ? null : (
                <>
                  <span data-before-total className="figure text-ink-2">
                    {total(result.before).toLocaleString("en-US")}
                  </span>
                  <ArrowRight aria-hidden="true" className="size-5 text-muted" />
                  <span className="sr-only"> to </span>
                </>
              )}
              <span data-after-total className="figure font-semibold text-ink">
                {total(after).toLocaleString("en-US")}
              </span>
            </p>
          </div>
          {COLUMNS.map((severity, i) => (
            <div key={severity} className="border-l border-rule px-2 py-4 text-right">
              <SeverityMark severity={severity} />
              <p className="figure mt-2 text-xl whitespace-nowrap text-ink">
                {noBefore || result.before[i] === after[i] ? (
                  after[i].toLocaleString("en-US")
                ) : (
                  <>
                    <span className="text-ink-2">{result.before[i].toLocaleString("en-US")}</span>
                    <span className="sr-only"> to </span>
                    <ArrowRight aria-hidden="true" className="mx-0.5 inline size-3 text-muted" />
                    <span className="font-semibold">{after[i].toLocaleString("en-US")}</span>
                  </>
                )}
              </p>
            </div>
          ))}
        </div>

        {answer ? (
        <table className="w-full min-w-[44rem] border-collapse text-[13px]">
          <colgroup>
            <col />
            <col className="w-36" />
            <col className="w-24" />
            <col className="w-32" />
            {COLUMNS.map((c) => (
              <col key={c} className="w-[5.5rem]" />
            ))}
          </colgroup>
          <GroupHead
            kind="added"
            icon={PackagePlus}
            words={<><span className="figure">{plural(added.length, "package", "packages")}</span> added</>}
            vector={sum(added.map((p) => vectorOf(p.cves)))}
            open={open.added}
            onToggle={() => setOpen((o) => ({ ...o, added: !o.added }))}
          >
            {added.map((p) => (
              <PackageRow key={p.name} p={p} strong />
            ))}
          </GroupHead>
          {hidden.length > 0 ? (
            <GroupHead
              kind="hidden"
              icon={EyeOff}
              words={plural(hidden.reduce((n, [, list]) => n + list.length, 0), "hidden dependency", "hidden dependencies")}
              vector={sum(hidden.flatMap(([, list]) => list.map((p) => vectorOf(p.cves))))}
              open={open.hidden}
              onToggle={() => setOpen((o) => ({ ...o, hidden: !o.hidden }))}
            >
              <HiddenRows groups={hidden} all={all} onShowAll={() => setAll(true)} />
            </GroupHead>
          ) : null}
          {alone ? null : (
            <tbody data-add-group="unchanged" className="border-t border-rule">
              <tr>
                <th scope="rowgroup" colSpan={4} className="px-4 py-3 text-left text-[15px] font-normal text-ink-2">
                  <span className="flex items-center gap-3">
                    <Minus aria-hidden="true" className="size-4 flex-none" />
                    <span>
                      <span className="figure font-semibold text-ink">{plural(result.add?.unchanged ?? 0, "package", "packages")}</span> unchanged
                    </span>
                  </span>
                </th>
                {pip ? <td colSpan={4} /> : <SeverityCells vector={result.before} />}
              </tr>
            </tbody>
          )}
        </table>
        ) : (
          <p className="px-4 py-3 text-[13px] text-muted">Loading the packages added.</p>
        )}
      </div>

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
            if (!cause && !sealMutation.isPending) sealMutation.mutate(JSON.parse(settled) as ExportRequest)
          }}
        >
          {sealMutation.isPending ? <LoaderCircle aria-hidden="true" className="motion-safe:animate-spin" /> : <Lock aria-hidden="true" />}
          {sealMutation.isPending ? "Sealing" : "Seal"}
        </Button>
      </div>
      {sealError ? (
        <div ref={sealCause} tabIndex={-1} data-seal-cause className="mt-3 scroll-mb-[calc(var(--tabbar-h)+1rem)] md:scroll-mb-4">
          <ProblemNotice status={sealError.status} problem={sealError.problem} />
        </div>
      ) : null}

      {openedGroup && openedItem ? (
        <SignalDecidePanel
          item={openedItem}
          flow="add"
          reason={reasons.reasons[openedGroup.key] ?? ""}
          onBack={() => void navigate({ to: "/add", search: { from: analysis.id, ...(alone ? {} : { project: project.id }) } })}
          onClose={() => setOpened(null)}
          onRecord={(_, text) => {
            reasons.setReason(openedGroup.key, text)
            setOpened(null)
          }}
        />
      ) : openedGroup ? (
        <AddDecidePanel
          name={openedSignal?.name ?? openedCarrier?.name ?? openedGroup.dependencies.join(", ")}
          version={openedSignal?.version ?? openedCarrier?.version ?? openedGroup.needs[0].version}
          via={openedPeer ? undefined : openedCarrier?.via}
          cves={cvesOf(result, [...new Set(openedGroup.needs.flatMap((n) => n.cves ?? []))])}
          advisories={result.advisories}
          newest={openedCarrier && !openedCarrier.via ? openedCarrier.version : undefined}
          publisher={openedCarrier?.publisher ?? openedSignal?.publisher ?? { state: "not-available" }}
          peer={openedPeer ? { peer: openedPeer.peer ?? "", range: peerOf(openedGroup.dependencies[0], openedPeer.peer)?.range ?? "", projectVersion: openedPeer.peerVersion ?? "" } : undefined}
          fact={openedSignal?.fact ?? (openedGroup.kind === "major-jump" || openedGroup.kind === "yanked" ? factOf(openedGroup) : undefined)}
          leaves={remove && !openedSignal ? openedGroup.dependencies[0] : undefined}
          reason={reasons.reasons[openedGroup.key] ?? ""}
          onClose={() => setOpened(null)}
          onRecord={(choice) => {
            if (choice.carry) reasons.setReason(openedGroup.key, choice.reason)
            else remove?.(openedGroup.dependencies[0])
            setOpened(null)
          }}
        />
      ) : null}
    </div>
  )
}

function NeedRow({ name, version, sub, fact, children }: { name: string; version?: string; sub?: ReactNode; fact: ReactNode; children: ReactNode }) {
  return (
    <div className="mx-2 mb-2 flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-rule-2 bg-bg/60 px-3 py-2.5">
      <div className="min-w-0 basis-56">
        <p className="[overflow-wrap:anywhere]">
          <span className="font-semibold text-ink">{name}</span>{" "}
          {version ? <span className="font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none]">{version}</span> : null}
        </p>
        {sub ? <p className="text-xs text-muted [overflow-wrap:anywhere]">{sub}</p> : null}
      </div>
      <div className="min-w-0 flex-1 basis-48 text-[13px] text-ink [overflow-wrap:anywhere]">{fact}</div>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  )
}

function ReasonChip({ recorded }: { recorded: boolean }) {
  return (
    <span className={cn("inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-[13px]", recorded ? "border-rule-2 text-ink-2" : "border-warn text-warn")}>
      <Pencil aria-hidden="true" className="size-3.5" />
      {recorded ? "Reason recorded" : "Reason missing"}
    </span>
  )
}

function DecideButton({ name, onClick }: { name: string; onClick: () => void }) {
  return (
    <Button type="button" variant="outline" aria-label={`Decide ${name}`} aria-haspopup="dialog" onClick={onClick}>
      <ChevronDown aria-hidden="true" className="-rotate-90" />
      Decide
    </Button>
  )
}

function SeverityCells({ vector, header = false }: { vector: number[]; header?: boolean }) {
  return (
    <>
      {COLUMNS.map((severity, i) => (
        <td key={severity} className={cn("border-l border-rule px-3 text-right align-top", header ? "py-3" : "py-2")}>
          <span className={cn("figure", (vector[i] ?? 0) > 0 ? "font-semibold text-ink" : "text-xs text-muted")}>{(vector[i] ?? 0).toLocaleString("en-US")}</span>
        </td>
      ))}
    </>
  )
}

const TH = "sticky top-0 z-10 bg-bg py-2 pr-3 text-left text-xs font-semibold text-muted"

function ColumnHeads() {
  return (
    <tr className="border-t border-rule">
      <th scope="col" className={cn(TH, "pl-4")}>Package</th>
      <th scope="col" className={TH}>Version</th>
      <th scope="col" className={TH}>Release age</th>
      <th scope="col" className={TH}>Publisher</th>
      {COLUMNS.map((severity) => (
        <th key={severity} scope="col" className={cn(TH, "border-l border-rule pl-3 text-right")}>
          <SeverityMark severity={severity} />
        </th>
      ))}
    </tr>
  )
}

function GroupHead({ kind, icon: Icon, words, vector, open, onToggle, children }: { kind: string; icon: typeof Minus; words: ReactNode; vector: number[]; open: boolean; onToggle: () => void; children: ReactNode }) {
  return (
    <tbody data-add-group={kind} className="border-t border-rule first:border-t-0">
      <tr>
        <th scope="rowgroup" colSpan={4} className="p-0 text-left font-normal">
          <button
            type="button"
            aria-expanded={open}
            onClick={onToggle}
            className="flex min-h-14 w-full items-center gap-3 px-4 py-2 text-left text-[15px] text-ink-2 transition-colors duration-150 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
          >
            <Icon aria-hidden="true" className="size-4 flex-none" />
            <span className="min-w-0 flex-1 [&_.figure]:font-semibold [&_.figure]:text-ink">{words}</span>
            <ChevronDown aria-hidden="true" className={cn("size-4 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", !open && "-rotate-90")} />
          </button>
        </th>
        <SeverityCells vector={vector} header />
      </tr>
      {open ? (
        <>
          <ColumnHeads />
          {children}
        </>
      ) : null}
    </tbody>
  )
}

function PackageRow({ p, strong = false }: { p: AddedPackage; strong?: boolean }) {
  return (
    <tr className="border-t border-rule">
      <td className="py-2 pr-3 pl-4 align-top">
        <span className={cn("text-ink [overflow-wrap:anywhere]", strong && "font-medium")}>{p.name}</span>
      </td>
      <td className="py-2 pr-3 align-top font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none] [overflow-wrap:anywhere]">{p.version}</td>
      <td className="py-2 pr-3 align-top whitespace-nowrap text-ink-2">{releaseAge(p.published) ?? "Not available"}</td>
      <td className="py-2 pr-3 align-top text-ink-2 [overflow-wrap:anywhere]">{publisherOf(p)}</td>
      <SeverityCells vector={vectorOf(p.cves)} />
    </tr>
  )
}

function HiddenRows({ groups, all, onShowAll }: { groups: [string, AddedPackage[]][]; all: boolean; onShowAll: () => void }) {
  // The groups with a known CVE come first, so the 15 rows shown hold them.
  const sorted = [...groups].sort(([, a], [, b]) => Number(b.some((p) => p.cves.length > 0)) - Number(a.some((p) => p.cves.length > 0)))
  const count = groups.reduce((n, [, list]) => n + list.length, 0)
  const cap = all ? Infinity : SHOWN
  const parts = sorted.map(([via, list], i) => {
    const before = sorted.slice(0, i).reduce((n, [, l]) => n + l.length, 0)
    return { via, list, shown: list.slice(0, Math.max(0, cap - before)), started: before < cap }
  })
  return (
    <>
      {parts.map(({ via, list, shown, started }) => {
        if (!started) return null
        return (
          <Fragment key={via}>
            <tr className="border-t border-rule">
              <td colSpan={4} className="py-2 pr-3 pl-4 text-muted [overflow-wrap:anywhere]">
                via <span className="font-semibold text-ink">{via}</span>
                {` · ${plural(list.length, "package", "packages")}`}
              </td>
              <SeverityCells vector={sum(list.map((p) => vectorOf(p.cves)))} />
            </tr>
            {shown.map((p) => (
              <PackageRow key={p.name} p={p} />
            ))}
          </Fragment>
        )
      })}
      {!all && count > SHOWN ? (
        <tr className="border-t border-rule">
          <td colSpan={8} className="px-4 py-2.5">
            <span className="flex flex-wrap items-center gap-3">
              <Button type="button" variant="outline" size="sm" aria-expanded={false} onClick={onShowAll}>
                <ChevronDown aria-hidden="true" />
                {`Show all ${plural(count, "hidden dependency", "hidden dependencies")}`}
              </Button>
              <span className="text-[13px] text-muted">{`${SHOWN} of ${count.toLocaleString("en-US")}`}</span>
            </span>
          </td>
        </tr>
      ) : null}
    </>
  )
}
