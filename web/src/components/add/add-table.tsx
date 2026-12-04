import { CircleCheck, ChevronDown, CircleX, LoaderCircle, Package, TriangleAlert, X } from "lucide-react"
import { Fragment, useState, type ReactNode } from "react"

import type { LookupCve } from "@/api/adds"
import type { components } from "@/api/schema"
import { SeverityMark, severityOf } from "@/components/session/review-panels"
import { Button } from "@/components/ui/button"
import { KIND_TERMS, SignalFacts } from "@/components/signals/signal-facts"
import { Term, type TermId } from "@/components/ui/term"
import { cveCounts, legendTotals, licenceShown, needsFix, severityCounts, type AddRow, type Ecosystem } from "@/lib/addRows"
import { orderSignalled, suites } from "@/lib/signals"
import { cn } from "@/lib/utils"

const SEVERITIES = ["critical", "high", "medium", "low"] as const
const REGISTRY: Record<Ecosystem, string> = { npm: "npm", pip: "PyPI" }
const COUNT = new Intl.NumberFormat("en-US")
const plural = (n: number, one: string, many: string) => `${COUNT.format(n)} ${n === 1 ? one : many}`

// From this many packages on, the signalled ones come in counted suites and the ones with no signal fold into one row.
const FOLD_AT = 20

// Dates read in the viewer's zone, the year only when it is not this one.
function day(value: string, now = new Date()): string {
  const date = new Date(value)
  const sameYear = date.getFullYear() === now.getFullYear()
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", ...(sameYear ? {} : { year: "numeric" }) }).format(date)
}

const timeOf = (date: Date) => new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" }).format(date)

/** When Check read the signals, against what, and the CVE database's date. */
export function checkedWords(checkedAt: string, ecosystem: Ecosystem, database: string | undefined, now = new Date()): string {
  const date = new Date(checkedAt)
  const when = date.toDateString() === now.toDateString() ? `today at ${timeOf(date)}` : `${day(checkedAt, now)} at ${timeOf(date)}`
  return database ? `Checked ${when} against ${REGISTRY[ecosystem]}, OSV and the CVE database of ${day(database, now)}` : `Checked ${when} against ${REGISTRY[ecosystem]} and OSV`
}

/** When the CVE lists were last updated: today with its time, else the day and the time. */
export function updated(value: string, now = new Date()): string {
  const date = new Date(value)
  return date.toDateString() === now.toDateString() ? `today, ${timeOf(date)}` : `${day(value, now)}, ${timeOf(date)}`
}

function fixOf(cve: LookupCve, ecosystem: Ecosystem): string {
  if (!cve.fixedIn) return "No fixed version"
  return cve.fixPublished === false ? `${cve.fixedIn} not on ${REGISTRY[ecosystem]}` : `Fixed in ${cve.fixedIn}`
}

type Open = "version" | "cves" | "licence" | "hidden"
export type Tone = "bad" | "warn" | undefined

// A tinted row is closed on all four sides across its cells; a detail row under it shares its tint and closes it.
export function edges(tone: Tone, top: boolean, bottom: boolean): string {
  if (!tone) return "[&>td]:border-b [&>td]:border-rule [@media(hover:hover)_and_(pointer:fine)]:hover:[&>td]:bg-hover"
  return cn(
    tone === "bad" ? "[&>td]:bg-bad-tint [&>td]:border-bad-line" : "[&>td]:bg-warn-tint [&>td]:border-warn-line",
    "[&>td:first-child]:border-l [&>td:last-child]:border-r",
    top && "[&>td]:border-t [&>td:first-child]:rounded-tl-lg [&>td:last-child]:rounded-tr-lg",
    bottom && "[&>td]:border-b [&>td:first-child]:rounded-bl-lg [&>td:last-child]:rounded-br-lg",
  )
}

const cell = "px-3 py-2.5 align-middle"
const muted = "text-muted"

interface AddTableProps {
  rows: AddRow[]
  ecosystem: Ecosystem
  withProject: boolean
  onRemove(key: string): void
  onVersion(key: string, version: string): void
  /** Rows drawn after the packages, given the table's column count: the missing peers of an add to a project. */
  after?(columns: number): ReactNode
}

/** The packages of an add, one row each, every fact in its fixed column under the legend and its totals. */
export function AddTable({ rows, ecosystem, withProject, onRemove, onVersion, after }: AddTableProps) {
  const [open, setOpen] = useState<Record<string, Open | undefined>>({})
  const [unfolded, setUnfolded] = useState(false)
  const totals = legendTotals(rows)
  const answered = rows.filter((row) => row.state !== "looking-up")
  const checkedAt = answered.map((row) => row.lookup?.checkedAt).filter((d): d is string => Boolean(d)).sort().at(-1)
  const signalCount = answered.reduce((sum, row) => sum + (row.lookup?.signals?.length ?? 0), 0)
  const notChecked = answered.filter((row) => row.state === "found" && !row.lookup?.signals).length
  const signalled = orderSignalled(answered.flatMap((row) => (row.lookup?.signals?.length ? [{ row, name: row.lookup.name, version: row.lookup.version ?? "", published: row.lookup.published, signals: row.lookup.signals }] : [])))
  const rest = rows.filter((row) => !signalled.some((s) => s.row === row))
  const long = rows.length >= FOLD_AT && signalled.length > 0
  const folded = long ? rest.filter((row) => row.state === "found" && !needsFix(row)) : []
  // Each term opens at its first appearance only, in the order the rows are drawn.
  const termsOf = new Map<string, TermId[]>()
  const defined = new Set<TermId>()
  for (const s of signalled) {
    const fresh = [...new Set(s.signals.map((signal) => KIND_TERMS[signal.kind]).filter((t): t is TermId => t !== undefined && !defined.has(t)))]
    fresh.forEach((t) => defined.add(t))
    termsOf.set(s.row.key, fresh)
  }
  const split = totals.cves.some((n) => n > 0)
  const database = rows.map((row) => row.lookup?.tree?.cveDatabase).filter((d): d is string => Boolean(d)).sort().at(-1)
  const facts = 5 + (withProject ? 1 : 0)
  const columns = facts + (split ? 4 : 1) + 1
  const toggle = (key: string, what: Open) => setOpen((now) => ({ ...now, [key]: now[key] === what ? undefined : what }))
  const th = "px-3 py-2 text-left text-xs font-medium text-muted"

  return (
    <div className="relative overflow-x-auto">
      <table className="w-full min-w-[46rem] border-separate border-spacing-0 text-[13px]">
        <thead>
          <tr>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Package</th>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Version</th>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Released</th>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Publisher</th>
            <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom")}>Licence</th>
            {withProject ? <th scope="col" rowSpan={split ? 2 : 1} className={cn(th, "align-bottom text-right")}>Pulls in</th> : null}
            <th scope="col" colSpan={split ? 4 : 1} className={cn(th, "text-right whitespace-nowrap", split && "text-center")}>
              Known CVEs <Term id="cve" />
            </th>
            <th scope="col" rowSpan={split ? 2 : 1} className="w-10">
              <span className="sr-only">Remove</span>
            </th>
          </tr>
          {split ? (
            <tr>
              {SEVERITIES.map((s) => (
                <th key={s} scope="col" className={cn(th, "w-16 text-center")}>
                  <SeverityMark severity={s} className="flex-col gap-0.5 text-xs" />
                </th>
              ))}
            </tr>
          ) : null}
          <tr className="bg-hover">
            <th scope="colgroup" colSpan={facts} className="border-b-2 border-ink px-3 py-2.5 text-left font-normal text-ink-2">
              <span className="inline-flex flex-wrap items-baseline gap-x-4 gap-y-1">
                <span>
                  <span className="figure text-[15px] text-ink">{COUNT.format(totals.packages)}</span> {totals.packages === 1 ? "package" : "packages"}
                  {withProject && totals.hidden > 0 ? <span>{` · ${plural(totals.hidden, "hidden dependency", "hidden dependencies")}`}</span> : null}
                </span>
                {checkedAt ? (
                  <span className="inline-flex items-center gap-0.5">
                    <span className={cn("inline-flex h-6 items-center gap-1 rounded-full border px-2 text-xs font-semibold", signalCount > 0 ? "border-warn-line text-warn" : "border-ok-line text-ok")}>
                      {signalCount > 0 ? <TriangleAlert aria-hidden="true" className="size-3.5" /> : <CircleCheck aria-hidden="true" className="size-3.5" />}
                      {plural(signalCount, "signal", "signals")}
                    </span>
                    <Term id="signals" />
                  </span>
                ) : null}
                {notChecked > 0 ? <span className="text-xs text-muted">{`Signals not available for ${plural(notChecked, "package", "packages")}`}</span> : null}
                {checkedAt ? (
                  <span className="text-xs text-muted">{checkedWords(checkedAt, ecosystem, database)}</span>
                ) : database ? (
                  <span className="text-xs text-muted">{`CVE lists updated ${updated(database)}`}</span>
                ) : null}
              </span>
            </th>
            {split ? (
              totals.cves.map((n, i) => (
                <th key={SEVERITIES[i]} scope="col" data-testid="cve-total" className="figure border-b-2 border-ink px-3 py-2.5 text-center text-[15px] text-ink">
                  {COUNT.format(n)}
                </th>
              ))
            ) : (
              <th scope="col" data-testid="cve-totals" className="figure border-b-2 border-ink px-3 py-2.5 text-right text-[15px] text-ink">
                0
              </th>
            )}
            <td className="border-b-2 border-ink" />
          </tr>
        </thead>
        <tbody>
          {(long ? suites(signalled, true) : [{ label: "", rows: signalled }]).map((suite) => (
            <Fragment key={suite.label}>
              {suite.label ? (
                <tr>
                  <th scope="colgroup" colSpan={columns} className="px-3 pt-4 pb-1.5 text-left text-xs font-normal text-muted">
                    <span className="font-semibold text-ink">{suite.label.slice(0, suite.label.indexOf(" with "))}</span>
                    {suite.label.slice(suite.label.indexOf(" with "))}
                  </th>
                </tr>
              ) : null}
              {suite.rows.map((s) => draw(s.row))}
            </Fragment>
          ))}
          {rest.filter((row) => !folded.includes(row)).map((row) => draw(row))}
          {folded.length > 0 ? <FoldRow rows={folded} split={split} withProject={withProject} open={unfolded} onToggle={() => setUnfolded(!unfolded)} /> : null}
          {unfolded ? folded.map((row) => draw(row)) : null}
          {after?.(columns)}
        </tbody>
      </table>
    </div>
  )

  function draw(row: AddRow) {
            const lookup = row.lookup
            const name = row.name
            const remove = (
              <td className={cn(cell, "w-10 px-1 text-right")}>
                <Button type="button" variant="ghost" size="icon" className="max-sm:size-11" aria-label={`Remove ${name}`} onClick={() => onRemove(row.key)}>
                  <X aria-hidden="true" />
                </Button>
              </td>
            )
            const nameCell = <td className={cn(cell, "min-w-40 font-semibold text-ink [overflow-wrap:anywhere]")}>{name}</td>

            if (row.state === "unknown" || row.state === "malformed") {
              const words = row.state === "unknown" ? `No package with this name on ${REGISTRY[ecosystem]}` : (lookup?.rule ?? "Breaks the name rule")
              return (
                <Fragment key={row.key}>
                <tr data-tone="bad" className={edges("bad", true, true)}>
                  {nameCell}
                  <td colSpan={columns - 2} className={cn(cell, "text-ink")}>
                    <span className="inline-flex items-start gap-2">
                      <CircleX aria-hidden="true" className="mt-px size-4 flex-none text-bad" />
                      <span className="[overflow-wrap:anywhere]">{words}</span>
                    </span>
                  </td>
                  {remove}
                </tr>
                </Fragment>
              )
            }

            const signals = lookup?.signals ?? []
            const tooNew = row.state === "too-new"
            const tone: Tone = tooNew || signals.length > 0 ? "warn" : undefined
            const shown = open[row.key]
            const counts = cveCounts(lookup)
            const tree = lookup?.tree
            const majors = lookup?.majors ?? []
            const version = lookup?.version ?? row.version
            const looking = row.state === "looking-up"
            const licence = lookup?.licence
            const shownLicence = licence?.state === "stated" && licence.expression ? licenceShown(licence.expression) : undefined
            const detail = shown !== undefined || tooNew || signals.length > 0
            const newPublisher = signals.some((signal) => signal.kind === "new-publisher")

            const facts: ReactNode = looking ? (
              <>
                <td className={cell}>
                  <span className="inline-flex items-center gap-1.5 text-muted">
                    <LoaderCircle aria-hidden="true" className="size-4 motion-safe:animate-spin" />
                    Looking up
                  </span>
                </td>
                <td colSpan={columns - 3} className={cell}>
                  <span aria-hidden="true" className="block h-2 w-2/3 rounded-full bg-hover" />
                </td>
              </>
            ) : (
              <>
                <td className={cell}>
                  {majors.length > 1 && version ? (
                    <button
                      type="button"
                      aria-expanded={shown === "version"}
                      onClick={() => toggle(row.key, "version")}
                      className="inline-flex min-h-8 items-center gap-1 rounded-md border border-field bg-bg px-2 font-mono text-[13px] font-semibold text-ink [overflow-wrap:anywhere] [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
                    >
                      <span className="min-w-0">{version}</span>
                      <ChevronDown aria-hidden="true" className={cn("size-3.5 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", shown === "version" && "rotate-180")} />
                    </button>
                  ) : version ? (
                    <span className="font-mono font-semibold text-ink [overflow-wrap:anywhere]">{version}</span>
                  ) : (
                    <span className={muted}>Not available</span>
                  )}
                </td>
                <td className={cn(cell, "whitespace-nowrap")}>
                  {lookup?.published ? (
                    tooNew ? (
                      <span className="inline-flex items-center gap-1 font-medium text-warn">
                        <TriangleAlert aria-hidden="true" className="size-3.5" />
                        <span className="text-warn">{day(lookup.published)}</span>
                      </span>
                    ) : (
                      <span className="text-ink-2">{day(lookup.published)}</span>
                    )
                  ) : (
                    <span className={muted}>Not available</span>
                  )}
                </td>
                <td className={cn(cell, "[overflow-wrap:anywhere]")}>
                  {lookup?.publisher.state === "named" && lookup.publisher.name ? (
                    <span className={newPublisher ? "font-medium text-warn" : "text-ink-2"}>{lookup.publisher.name}</span>
                  ) : lookup?.publisher.state === "no-attestation" ? (
                    <span className="text-ink-2">No attestation</span>
                  ) : (
                    <span className={muted}>Not available</span>
                  )}
                </td>
                <td className={cn(cell, "[overflow-wrap:anywhere]")}>
                  {shownLicence ? (
                    <span className="inline-flex flex-wrap items-center gap-1.5">
                      <span className="text-ink-2">{shownLicence.first}</span>
                      {shownLicence.more > 0 ? (
                        <button
                          type="button"
                          aria-expanded={shown === "licence"}
                          aria-label={`${shownLicence.more} more ${shownLicence.more === 1 ? "licence" : "licences"} of ${name}`}
                          onClick={() => toggle(row.key, "licence")}
                          className="inline-flex min-h-8 min-w-8 items-center justify-center rounded-md border border-field bg-bg px-1.5 text-xs font-semibold text-ink [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
                        >
                          {`+${shownLicence.more}`}
                        </button>
                      ) : null}
                    </span>
                  ) : licence?.state === "not-stated" ? (
                    <span className="text-ink-2">Not stated</span>
                  ) : (
                    <span className={muted}>Not available</span>
                  )}
                </td>
                {withProject ? (
                  <td className={cn(cell, "text-right")}>
                    {!tree ? (
                      <span className={muted}>Not available</span>
                    ) : tree.hidden.length > 0 ? (
                      <button
                        type="button"
                        aria-expanded={shown === "hidden"}
                        aria-label={`${plural(tree.hidden.length, "hidden dependency", "hidden dependencies")} of ${name}`}
                        onClick={() => toggle(row.key, "hidden")}
                        className="inline-flex min-h-8 min-w-8 items-center justify-end gap-0.5 rounded-md px-1.5 font-semibold text-ink [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
                      >
                        <span className="figure">{COUNT.format(tree.hidden.length)}</span>
                        <ChevronDown aria-hidden="true" className={cn("size-3.5 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", shown === "hidden" && "rotate-180")} />
                      </button>
                    ) : (
                      <span className={muted}>0</span>
                    )}
                  </td>
                ) : null}
                {!tree ? (
                  <td colSpan={split ? 4 : 1} className={cn(cell, "text-right", muted)}>
                    Not available
                  </td>
                ) : split ? (
                  counts.map((n, i) => (
                    <td key={SEVERITIES[i]} className={cn(cell, "text-center")}>
                      {n > 0 ? (
                        <button
                          type="button"
                          aria-expanded={shown === "cves"}
                          aria-label={`${n} ${SEVERITIES[i]} ${n === 1 ? "CVE" : "CVEs"} on ${name}`}
                          onClick={() => toggle(row.key, "cves")}
                          className="inline-flex min-h-8 min-w-8 items-center justify-center rounded-md px-1.5 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
                        >
                          <SeverityMark severity={SEVERITIES[i]} count={n} />
                        </button>
                      ) : (
                        <span className={muted}>0</span>
                      )}
                    </td>
                  ))
                ) : (
                  <td className={cn(cell, "text-right")}>
                    <span className={muted}>0</span>
                  </td>
                )}
              </>
            )

            return (
              <Fragment key={row.key}>
                <tr data-tone={tone} className={edges(tone, true, !detail)}>
                  {nameCell}
                  {facts}
                  {remove}
                </tr>
                {signals.length > 0 ? (
                  <tr data-tone="warn" className={edges(tone, false, shown === undefined && !tooNew)}>
                    <td className={cn(cell, "pt-1 align-top")}>
                      <span className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-warn">
                        <TriangleAlert aria-hidden="true" className="size-4 flex-none" />
                        {plural(signals.length, "signal", "signals")}
                      </span>
                    </td>
                    <td colSpan={columns - 1} className={cn(cell, "pt-1")}>
                      <SignalFacts signals={signals} publisherShown={lookup?.publisher.state === "named"} terms={termsOf.get(row.key) ?? []} />
                    </td>
                  </tr>
                ) : null}
                {shown === "version" && !looking ? (
                  <Detail label="Version" columns={columns} tone={tone} last={!tooNew}>
                    <span role="group" aria-label={`Versions of ${name}`} className="inline-flex flex-wrap gap-1 rounded-lg border border-rule-2 bg-hover p-0.5">
                      {majors.map((major, i) => (
                        <button
                          key={major}
                          type="button"
                          aria-pressed={major === version}
                          onClick={() => {
                            setOpen((now) => ({ ...now, [row.key]: undefined }))
                            if (major !== version) onVersion(row.key, major)
                          }}
                          className={cn("inline-flex min-h-8 items-center gap-2 rounded-md px-2.5 text-left", major === version ? "bg-bg font-semibold text-ink shadow-sm" : "text-ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-sel")}
                        >
                          <span className="font-mono [overflow-wrap:anywhere]">{major}</span>
                          <span className="text-xs text-muted">{i === 0 ? "newest" : `newest ${major.split(".")[0]}.x`}</span>
                        </button>
                      ))}
                    </span>
                  </Detail>
                ) : null}
                {shown === "cves" && tree ? (
                  <Detail label="Known CVEs" columns={columns} tone={tone} last={!tooNew}>
                    <ul aria-label={`Known CVEs of ${name}`} className="grid gap-1">
                      {tree.cves.map((cve) => (
                        <li key={`${cve.id} ${cve.package ?? ""}`} className="flex flex-wrap items-baseline gap-x-4 gap-y-0.5">
                          <span className="font-mono text-xs text-ink [overflow-wrap:anywhere]">{cve.id}</span>
                          <SeverityMark severity={severityOf(cve)} />
                          <span className="text-ink-2 [overflow-wrap:anywhere]">{fixOf(cve, ecosystem)}</span>
                        </li>
                      ))}
                    </ul>
                  </Detail>
                ) : null}
                {shown === "licence" && licence?.expression ? (
                  <Detail label="Licence" columns={columns} tone={tone} last={!tooNew}>
                    <span className="text-ink-2 [overflow-wrap:anywhere]">{licence.expression}</span>
                  </Detail>
                ) : null}
                {shown === "hidden" && tree
                  ? tree.hidden.map((dep, i) => <HiddenRow key={`${dep.name} ${dep.version}`} dep={dep} split={split} tone={tone} last={!tooNew && i === tree.hidden.length - 1} withProject={withProject} />)
                  : null}
                {tooNew ? (
                  <Detail label="Version" columns={columns} tone={tone} last>
                    <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-2">
                      <span className="inline-flex items-center gap-1.5 font-medium text-ink">
                        <TriangleAlert aria-hidden="true" className="size-4 text-warn" />
                        Too new for this instance
                      </span>
                      {lookup?.accepted ? (
                        <Button type="button" variant="outline" size="sm" onClick={() => onVersion(row.key, lookup.accepted as string)}>
                          {`Use ${lookup.accepted}`}
                        </Button>
                      ) : null}
                    </span>
                  </Detail>
                ) : null}
              </Fragment>
            )
  }
}

type Hidden = components["schemas"]["AddedPackage"]

// A hidden dependency reads as an added package in the same columns, its name indented in regular weight.
function HiddenRow({ dep, split, tone, last, withProject }: { dep: Hidden; split: boolean; tone: Tone; last: boolean; withProject: boolean }) {
  const counts = severityCounts(dep.cves)
  return (
    <tr data-hidden className={edges(tone, false, last)}>
      <td className={cn(cell, "pl-7 text-ink-2 [overflow-wrap:anywhere]")}>{dep.name}</td>
      <td className={cn(cell, "font-mono font-semibold text-ink [overflow-wrap:anywhere]")}>{dep.version}</td>
      <td className={cn(cell, "whitespace-nowrap")}>{dep.published ? <span className="text-ink-2">{day(dep.published)}</span> : <span className={muted}>Not available</span>}</td>
      <td className={cn(cell, "[overflow-wrap:anywhere]")}>
        {dep.publisher.state === "named" && dep.publisher.name ? (
          <span className="text-ink-2">{dep.publisher.name}</span>
        ) : dep.publisher.state === "no-attestation" ? (
          <span className="text-ink-2">No attestation</span>
        ) : (
          <span className={muted}>Not available</span>
        )}
      </td>
      <td className={cell} />
      {withProject ? <td className={cell} /> : null}
      {split ? (
        counts.map((n, i) => (
          <td key={SEVERITIES[i]} className={cn(cell, "text-center")}>
            {n > 0 ? <SeverityMark severity={SEVERITIES[i]} count={n} /> : <span className={muted}>0</span>}
          </td>
        ))
      ) : (
        <td className={cn(cell, "text-right")}>
          <span className={muted}>0</span>
        </td>
      )}
      <td className={cell} />
    </tr>
  )
}

// The packages with no signal of a long add, folded into one row that keeps their CVE counts under their columns.
function FoldRow({ rows, split, withProject, open, onToggle }: { rows: AddRow[]; split: boolean; withProject: boolean; open: boolean; onToggle(): void }) {
  const counts = rows.reduce<number[]>((sum, row) => cveCounts(row.lookup).map((n, i) => sum[i] + n), [0, 0, 0, 0])
  const hidden = rows.reduce((sum, row) => sum + (row.lookup?.tree?.hidden.length ?? 0), 0)
  const cves = counts.flatMap((n, i) => (n > 0 ? [`, ${n} ${SEVERITIES[i]} ${n === 1 ? "CVE" : "CVEs"}`] : [])).join("")
  return (
    <tr className={edges(undefined, false, true)}>
      <td colSpan={5} className={cell}>
        <button
          type="button"
          aria-expanded={open}
          aria-label={`${plural(rows.length, "package", "packages")} with no signal${cves}`}
          onClick={onToggle}
          className="inline-flex min-h-8 items-center gap-2 rounded-md px-1.5 text-ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
        >
          <Package aria-hidden="true" className="size-4 flex-none text-muted" />
          <span>
            <span className="font-semibold text-ink">{plural(rows.length, "package", "packages")}</span> with no signal
          </span>
          <ChevronDown aria-hidden="true" className={cn("size-3.5 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", open && "rotate-180")} />
        </button>
      </td>
      {withProject ? <td className={cn(cell, "text-right font-semibold text-ink")}>{COUNT.format(hidden)}</td> : null}
      {split ? (
        counts.map((n, i) => (
          <td key={SEVERITIES[i]} className={cn(cell, "text-center")}>
            {n > 0 ? <SeverityMark severity={SEVERITIES[i]} count={n} /> : <span className={muted}>0</span>}
          </td>
        ))
      ) : (
        <td className={cn(cell, "text-right")}>
          <span className={muted}>0</span>
        </td>
      )}
      <td className={cell} />
    </tr>
  )
}

function Detail({ label, columns, tone, last, children }: { label: string; columns: number; tone: Tone; last: boolean; children: ReactNode }) {
  return (
    <tr className={edges(tone, false, last)}>
      <td className={cn(cell, "pt-1 align-top text-xs font-medium text-muted")}>{label}</td>
      <td colSpan={columns - 1} className={cn(cell, "pt-1")}>
        {children}
      </td>
    </tr>
  )
}
