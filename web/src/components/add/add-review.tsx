import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Link, useNavigate } from "@tanstack/react-router"
import { ArrowLeft, ArrowRight, Ban, ChevronDown, CircleAlert, EyeOff, LoaderCircle, Lock, Minus, PackagePlus, PackageX, Pencil, Plug } from "lucide-react"
import { Fragment, useId, useState, type ReactNode } from "react"

import { ProblemError } from "@/api/client"
import { queueExport, type Analysis, type AnalysisResult, type Project } from "@/api/projects"
import { getInstance } from "@/api/settings"
import { ProblemNotice } from "@/components/problem-notice"
import { AddDecidePanel, CveId, SeverityMark, releaseAge, severityOf } from "@/components/session/review-panels"
import { StepBar, type StepId } from "@/components/step-bar"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { useReasons } from "@/hooks/use-selection"
import { addAfter, addGroups, addSelection, brought, nameOf, peerFact, sealWaitsFor, vectorOf, type AddedPackage, type ReviewPolicy } from "@/lib/addReview"
import { reasonKey, reasonProblem, reasonsToSend, type NeededReason } from "@/lib/requiredReasons"
import { sessionSteps } from "@/lib/sessionSteps"
import { cn } from "@/lib/utils"

const COLUMNS = ["critical", "high", "medium", "low"] as const
/** Rows a hidden group shows before "Show all". */
const SHOWN = 15
// Until the instance answers, every rule asks a reason; the server checks the real rules at Seal.
const ASK: ReviewPolicy = { proposeOtherMajors: false, majorJump: "reason", cveWithoutFix: "reason", yanked: "reason", peerMismatch: "reason" }

const plural = (n: number, one: string, many: string) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`
const total = (vector: number[]) => vector.reduce((sum, n) => sum + n, 0)
const sum = (vectors: number[][]) => vectors.reduce((t, v) => t.map((n, i) => n + (v[i] ?? 0)), [0, 0, 0, 0, 0])
const withoutFix = (cve: { fixedIn?: string }) => (cve.fixedIn ?? "").trim() === ""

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

type Opened = { need: NeededReason }

interface AddReviewProps {
  project: Project
  analysis: Analysis
  result: AnalysisResult
  onNavigateStep?: (step: StepId) => void
}

/**
 * The Review step of an add: what needs the developer first, then the known CVEs before and after, then
 * what the add brings. A removal takes a package and what only it brings out of every figure, with no new
 * analysis; Seal sends an update's export request.
 */
export function AddReview({ project, analysis, result, onNavigateStep }: AddReviewProps) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const reasons = useReasons(analysis.id)
  const [removed, setRemoved] = useState<ReadonlySet<string>>(new Set())
  const [opened, setOpened] = useState<Opened | null>(null)
  const [open, setOpen] = useState({ added: true, hidden: false })
  const [all, setAll] = useState(false)
  const causeId = useId()
  const instance = useQuery({ queryKey: ["instance"], queryFn: getInstance, staleTime: Infinity })

  const pip = project.ecosystem === "pip"
  const alone = analysis.add?.alone ?? false
  // A pip analysis measures no before for the set an add joins.
  const noBefore = alone || pip
  const groups = addGroups(result, removed, instance.data?.policy.review ?? ASK, pip ? "PyPI" : "npm")
  const after = addAfter(result, removed)
  const cause = sealWaitsFor(groups, reasons.reasons, pip)
  const waiting = groups.needs.filter((n) => {
    const text = reasons.reasons[reasonKey(n)] ?? ""
    return text.trim() === "" || reasonProblem(text) !== undefined
  })
  const count = new Set(groups.refused.map((r) => r.name)).size + waiting.length
  const title =
    groups.added.length === 0 ? "Nothing to seal" : count === 0 ? "Ready to seal" : count === 1 ? "One thing needs you" : `${plural(count, "thing", "things")} need you`

  const go = (step: StepId) => {
    if (onNavigateStep) onNavigateStep(step)
    else void navigate({ to: "/crossings/$projectId", params: { projectId: project.id }, search: { analysis: analysis.id } })
  }
  const steps = sessionSteps({ project, analysis, current: "review", onNavigate: go })

  const sealMutation = useMutation({
    mutationFn: () => queueExport(project.id, analysis.id, { selection: addSelection(result, removed), includeProject: false, reasons: reasonsToSend(groups.needs, reasons.reasons) }),
    onSuccess: (created) => {
      queryClient.setQueryData(["project", project.id], (prev: Project | undefined) => (prev ? { ...prev, exports: [...(prev.exports ?? []), created] } : prev))
      go("export")
    },
  })
  const sealError = sealMutation.error instanceof ProblemError ? sealMutation.error : null

  // A pip export carries the analysis's whole set, so nothing can leave it here.
  const remove = pip ? undefined : (name: string) => setRemoved((was) => new Set([...was, name]))
  const hidden = Object.entries(groups.hiddenBy)
  const peers = (result.add?.peers ?? []).filter((p) => groups.needs.some((n) => n.kind === "peer-mismatch" && n.label === p.dependency))
  // One row and one reason per package, whatever the count of its peers.
  const peerRows = [...new Set(peers.map((p) => p.dependency))].map((name) => peers.filter((p) => p.dependency === name))
  const cveNeeds = groups.needs.filter((n) => n.kind === "cve-without-fix")
  const openIds = cveNeeds.reduce((n, need) => n + new Set(brought(result, need.dependencies[0]).filter((c) => withoutFix(c) && (nameOf(c.package) || need.dependencies[0]) === need.label).map((c) => c.id)).size, 0)
  const packageOf = (name: string) => result.add?.packages.find((p) => p.name === name)

  const openedNeed = opened?.need
  const openedPeer = openedNeed?.kind === "peer-mismatch" ? result.add?.peers.find((p) => p.dependency === openedNeed.label) : undefined
  const bringer = openedNeed?.dependencies[0] ?? ""
  const openedPackage = openedNeed ? (packageOf(openedNeed.label) ?? packageOf(bringer)) : undefined
  const openedCves = openedNeed?.kind === "cve-without-fix" ? brought(result, bringer).filter((c) => withoutFix(c) && (nameOf(c.package) || bringer) === openedNeed.label) : []

  return (
    <div className="animate-enter mx-auto flex w-full max-w-240 flex-1 flex-col px-5 py-9">
      <StepBar steps={steps} />
      <h1 className="text-[28px] font-bold tracking-tight text-ink">{title}</h1>
      <p className="mt-1 mb-5 text-[15px] text-muted">
        {`Analysed ${analysedWhen(analysis.createdAt)}`}
        {analysis.trivyDbDate ? (
          <>
            {" against the CVE database of "}
            <span className="font-semibold text-ink">{DAY.format(new Date(analysis.trivyDbDate))}</span>
          </>
        ) : null}
      </p>

      {groups.refused.length + peers.length + cveNeeds.length > 0 ? (
        <div data-add-needs className="mb-5 flex flex-col gap-4">
          {groups.refused.length > 0 ? (
            <section data-add-refused aria-label="Refused" className="tinted-bad overflow-hidden rounded-xl">
              <p className="flex items-center gap-2 px-4 py-2.5 text-[15px] text-ink">
                <Ban aria-hidden="true" className="size-4 flex-none text-bad" />
                <span className="font-semibold text-bad">Refused</span>
                <span className="text-muted">{` · ${plural(new Set(groups.refused.map((r) => r.name)).size, "package added", "packages added")}`}</span>
              </p>
              {groups.refused.map((r) => (
                <NeedRow key={`${r.name}:${r.fact}`} name={r.name} version={packageOf(r.name)?.version} fact={r.fact}>
                  {remove ? (
                    <Button type="button" variant="outline" onClick={() => remove(r.name)}>
                      <PackageX aria-hidden="true" />
                      {`Remove ${r.name}`}
                    </Button>
                  ) : (
                    <Button asChild variant="outline">
                      <Link to="/add" search={{ from: analysis.id, ...(alone ? {} : { project: project.id }) }}>
                        <ArrowLeft aria-hidden="true" />
                        Back to Check
                      </Link>
                    </Button>
                  )}
                </NeedRow>
              ))}
            </section>
          ) : null}
          {peers.length > 0 ? (
            <section aria-label="Peer conflicts" className="tinted-warn overflow-hidden rounded-xl">
              <p className="flex items-center gap-2 px-4 py-2.5 text-[15px] text-ink-2">
                <Plug aria-hidden="true" className="size-4 flex-none text-warn" />
                <span>
                  <span className="font-semibold text-ink">{plural(peers.length, "peer conflict", "peer conflicts")}</span> in the packages added
                </span>
              </p>
              {peerRows.map((rows) => {
                const p = rows[0]
                const need = groups.needs.find((n) => n.kind === "peer-mismatch" && n.label === p.dependency)!
                return (
                  <NeedRow
                    key={p.dependency}
                    name={p.dependency}
                    version={p.version}
                    sub={rows.map((r, i) => (
                      <Fragment key={r.peer}>
                        {`${i > 0 ? ", " : ""}peer ${r.peer} `}
                        <span className="font-mono [font-variant-ligatures:none]">{r.range}</span>
                      </Fragment>
                    ))}
                    fact={rows.map((r) => (
                      <span key={r.peer} className="block">
                        {`${project.name} has `}
                        <span className="font-mono font-semibold [font-variant-ligatures:none]">{`${r.peer} ${r.projectVersion}`}</span>
                        {`. ${peerFact(r)}`}
                      </span>
                    ))}
                  >
                    <ReasonChip recorded={!waiting.includes(need)} />
                    {remove ? (
                      <Button type="button" variant="outline" aria-label={`Remove ${p.dependency}`} onClick={() => remove(p.dependency)}>
                        <PackageX aria-hidden="true" />
                        Remove
                      </Button>
                    ) : null}
                    <DecideButton name={p.dependency} onClick={() => setOpened({ need })} />
                  </NeedRow>
                )
              })}
            </section>
          ) : null}
          {cveNeeds.length > 0 ? (
            <section aria-label="Known CVEs with no fixed version" className="tinted-warn overflow-hidden rounded-xl">
              <p className="flex items-center gap-2 px-4 py-2.5 text-[15px] text-ink-2">
                <CircleAlert aria-hidden="true" className="size-4 flex-none text-warn" />
                <span>
                  <span className="font-semibold text-ink">{plural(openIds, "known CVE", "known CVEs")}</span>
                  {" with no fixed version, in "}
                  <span className="font-semibold text-ink">{plural(cveNeeds.length, "package", "packages")}</span> the add brings
                </span>
              </p>
              {cveNeeds.map((need) => {
                const carrier = packageOf(need.label)
                const ids = brought(result, need.dependencies[0]).filter((c) => withoutFix(c) && (nameOf(c.package) || need.dependencies[0]) === need.label)
                return (
                  <NeedRow
                    key={reasonKey(need)}
                    name={need.label}
                    version={carrier?.version}
                    sub={carrier?.via ? `via ${carrier.via}` : undefined}
                    fact={
                      <span className="flex flex-wrap gap-x-3 gap-y-1">
                        {ids.map((c) => (
                          <span key={c.id} className="inline-flex items-center gap-1.5">
                            <CveId id={c.id} />
                            <SeverityMark severity={severityOf(c)} />
                          </span>
                        ))}
                      </span>
                    }
                  >
                    <ReasonChip recorded={!waiting.includes(need)} />
                    <DecideButton name={need.label} onClick={() => setOpened({ need })} />
                  </NeedRow>
                )
              })}
            </section>
          ) : null}
        </div>
      ) : null}

      <div className="overflow-x-auto rounded-xl border border-rule bg-bg md:overflow-visible">
        <div data-known-cves className="grid grid-cols-[1fr_repeat(4,5.5rem)] border-b border-rule">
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
              <p className="figure mt-2 text-xl text-ink">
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
            words={<><span className="figure">{plural(groups.added.length, "package", "packages")}</span> added</>}
            vector={sum(groups.added.map((p) => vectorOf(p.cves)))}
            open={open.added}
            onToggle={() => setOpen((o) => ({ ...o, added: !o.added }))}
          >
            {groups.added.map((p) => (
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
                      <span className="figure font-semibold text-ink">{plural(groups.unchanged, "package", "packages")}</span> unchanged
                    </span>
                  </span>
                </th>
                {pip ? <td colSpan={4} /> : <SeverityCells vector={result.before} />}
              </tr>
            </tbody>
          )}
        </table>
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
            if (!cause && !sealMutation.isPending) sealMutation.mutate()
          }}
        >
          {sealMutation.isPending ? <LoaderCircle aria-hidden="true" className="motion-safe:animate-spin" /> : <Lock aria-hidden="true" />}
          {sealMutation.isPending ? "Sealing" : "Seal"}
        </Button>
      </div>
      {sealError ? <ProblemNotice status={sealError.status} problem={sealError.problem} className="mt-3" /> : null}

      {openedNeed ? (
        <AddDecidePanel
          name={openedPeer ? openedPeer.dependency : openedNeed.label}
          version={openedPeer ? openedPeer.version : (openedPackage?.version ?? "")}
          via={openedPeer ? undefined : openedPackage?.via}
          cves={openedCves}
          advisories={result.advisories}
          newest={openedPackage && !openedPackage.via ? openedPackage.version : undefined}
          publisher={openedPackage?.publisher ?? { state: "not-available" }}
          peer={openedPeer}
          leaves={remove ? bringer : undefined}
          reason={reasons.reasons[reasonKey(openedNeed)] ?? ""}
          onClose={() => setOpened(null)}
          onRecord={(choice) => {
            if (choice.carry) reasons.setReason(reasonKey(openedNeed), choice.reason)
            else remove?.(bringer)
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
