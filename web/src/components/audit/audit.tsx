import { Link, useNavigate } from "@tanstack/react-router"
import { ChevronDown, ChevronLeft, ChevronRight, CircleCheck, CirclePause, CircleX, Download, LoaderCircle, Stamp, TriangleAlert, type LucideIcon } from "lucide-react"
import { Fragment, useId, useState, type ReactNode } from "react"

import { useBrand } from "@/components/frame/brand"
import { SeverityMark } from "@/components/report/report-lists"
import { Change, Move } from "@/components/report/report-states"
import { Button } from "@/components/ui/button"
import { Term } from "@/components/ui/term"
import { monthRange, type Audit } from "@/import/api/queries"
import { kindWords } from "@/lib/signals"
import { cn } from "@/lib/utils"

import { auditCsv, carriedLabel, carriedPieces, carriedWords, counted, crossingName, monthName, monthTotals, noFigures, plural, resultOf, seenStamps, SEVERITIES, shortFact, signalsNotChecked, type AuditRow, type Carried, type Words } from "./audit-csv"

export { carriedWords, counted, monthRange }

const COUNT = new Intl.NumberFormat("en-US")

/** The month a time falls in, YYYY-MM, in the reader's zone. */
export function currentMonth(now: Date): string {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`
}

const shift = (month: string, by: number) => {
  const [year, m] = month.split("-").map(Number)
  return currentMonth(new Date(year, m - 1 + by, 1))
}

/** A month in the address: YYYY-MM, no later than the current one; anything else reads as the current month. */
export function monthAsked(asked: unknown, now: Date): string {
  const current = currentMonth(now)
  return typeof asked === "string" && /^\d{4}-(0[1-9]|1[0-2])$/.test(asked) && asked <= current ? asked : current
}

/** When the audit was read: "As of today, 08:12", else "As of 29 Nov, 08:12". */
function asOf(readAt: number): string {
  const at = new Date(readAt)
  const time = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" }).format(at)
  if (at.toDateString() === new Date().toDateString()) return `As of today, ${time}`
  return `As of ${new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" }).format(at)}, ${time}`
}

/** ‹ or ›, named by the month it opens; a blocked one stays focusable and says why on hover and focus. */
function Step({ to, icon: Icon, blocked, edge }: { to: string; icon: LucideIcon; blocked?: string; edge: "left" | "right" }) {
  const navigate = useNavigate()
  const id = useId()
  return (
    <span className="group relative inline-flex">
      <Button
        type="button"
        variant="outline"
        size="icon"
        aria-label={monthName(to)}
        aria-disabled={blocked ? "true" : undefined}
        aria-describedby={blocked ? id : undefined}
        className="max-sm:size-11"
        onClick={() => {
          if (!blocked) void navigate({ to: "/audit", search: { month: to } })
        }}
      >
        <Icon aria-hidden="true" />
      </Button>
      {blocked ? (
        <span id={id} role="tooltip" className={cn("pointer-events-none invisible absolute top-full z-30 mt-1.5 w-max max-w-56 rounded-md border border-rule-2 bg-bg px-2 py-1 text-xs text-ink shadow-sm group-focus-within:visible group-hover:visible", edge === "left" ? "left-0" : "right-0")}>
          {blocked}
        </span>
      ) : null}
    </span>
  )
}

/** The page's title and its month, with ‹ and ›. Before the audit is read, nothing holds ‹ back. */
export function AuditHead({ month, audit, aside }: { month: string; audit?: Audit; aside?: ReactNode }) {
  const current = currentMonth(new Date())
  const oldest = audit ? (audit.oldest ? currentMonth(new Date(audit.oldest)) : current) : undefined
  return (
    <>
      <h1 className="text-[28px] font-semibold tracking-tight text-ink">Audit</h1>
      <div className="mt-3 flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div className="flex items-center gap-3 max-sm:w-full max-sm:justify-between">
          <Step to={shift(month, -1)} icon={ChevronLeft} edge="left" blocked={oldest !== undefined && month <= oldest ? (audit?.oldest ? `No import before ${monthName(oldest)}` : "No import yet") : undefined} />
          <h2 className="min-w-36 text-center text-lg font-semibold text-ink">{monthName(month)}</h2>
          <Step to={shift(month, 1)} icon={ChevronRight} edge="right" blocked={month >= current ? `${monthName(month)} is the current month` : undefined} />
        </div>
        {aside}
      </div>
    </>
  )
}

/** One severity of one import: its count when it did not move, else before → after with the change under it. */
function Sounding({ before, after }: { before: number; after?: number }) {
  if (after === undefined || after === before) return <span className={cn("text-[15px] tabular-nums", before === 0 || after === undefined ? "text-muted" : "text-ink")}>{COUNT.format(before)}</span>
  return (
    <span className="inline-flex flex-col items-end gap-1">
      <Move before={before} after={after} size="cell" className="justify-end" />
      <Change before={before} after={after} />
    </span>
  )
}

const TONE = {
  ok: { icon: CircleCheck, chip: "border-ok-line text-ok" },
  bad: { icon: CircleX, chip: "border-bad-line text-bad" },
  warn: { icon: CirclePause, chip: "border-warn-line text-warn" },
  neutral: { icon: LoaderCircle, chip: "border-rule-2 text-ink-2" },
} as const

function Result({ row }: { row: AuditRow }) {
  const result = resultOf(row)
  const { icon: Icon, chip } = TONE[result.tone]
  return (
    <>
      <span className={cn("inline-flex items-center gap-1 rounded-full border bg-bg px-1.5 text-[13px] leading-6 font-medium whitespace-nowrap", chip)}>
        <Icon aria-hidden="true" className="size-3.5 flex-none" />
        {result.label}
      </span>
      {result.missing ? <span className="mt-1 block text-[13px] text-bad">{`${COUNT.format(result.missing)} not in Nexus`}</span> : null}
    </>
  )
}

/** A signalled package's signals: each kind with its fact in short, then where and when they were seen; a record that kept no facts says so. */
function SignalLines({ item, ecosystem }: { item: Carried; ecosystem: AuditRow["ecosystem"] }) {
  const warn = "inline-flex items-center gap-1.5 font-medium text-warn"
  if (!item.facts) {
    return (
      <span className="mt-0.5 grid gap-0.5 text-[13px]">
        <span className={warn}>
          <TriangleAlert aria-hidden="true" className="size-3.5 flex-none" />
          {carriedLabel(item)}
        </span>
        <span className="text-muted">Facts not recorded; the report lists them.</span>
      </span>
    )
  }
  return (
    <span className="mt-0.5 grid gap-0.5 text-[13px]">
      {item.facts.map((signal, i) => (
        <span key={`${signal.kind} ${i}`} className="flex flex-wrap items-baseline gap-x-2">
          <span className={cn(warn, "self-center")}>
            <TriangleAlert aria-hidden="true" className="size-3.5 flex-none" />
            {kindWords(signal.kind)}
          </span>
          {shortFact(signal) ? (
            <>
              {" "}
              <span className="min-w-0 text-ink-2 wrap-break-word">{shortFact(signal)}</span>
            </>
          ) : null}
        </span>
      ))}
      {seenStamps(item.facts, ecosystem).map((stamp) => (
        <span key={stamp} className="inline-flex items-center gap-1.5 text-muted">
          <Stamp aria-hidden="true" className="size-3.5 flex-none" />
          <span className="min-w-0 wrap-break-word">{stamp}</span>
        </span>
      ))}
    </span>
  )
}

/** Carried words with each signal count in amber. */
function CarriedText({ words }: { words: Words }) {
  return words.map((w, i) => (w.signal ? <span key={i} className="font-semibold text-warn">{w.text}</span> : <Fragment key={i}>{w.text}</Fragment>))
}

/** One carried item: what crossed with it on the left, its reason in full on the right, and no author. */
function Item({ item, ecosystem }: { item: Carried; ecosystem: AuditRow["ecosystem"] }) {
  return (
    <li className="grid gap-x-6 gap-y-1 border-t border-rule px-4 py-3 first:border-t-0 sm:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
      <div className="min-w-0">
        <span className="font-mono text-[13px] font-semibold text-ink wrap-break-word">{item.subject}</span>
        {item.kind === "signal" ? (
          <SignalLines item={item} ecosystem={ecosystem} />
        ) : (
          <span className="mt-0.5 flex flex-wrap gap-x-2 text-[13px] text-muted">
            {item.kind === "cve" ? (
              <>
                {carriedLabel(item)}
                {(item.ids ?? []).map((id) => (
                  <span key={id} className="font-mono text-xs text-ink-2">
                    {id}
                  </span>
                ))}
              </>
            ) : (
              <span className="min-w-0 wrap-break-word">{carriedLabel(item)}</span>
            )}
          </span>
        )}
      </div>
      <p className="min-w-0 text-sm whitespace-pre-line text-ink wrap-break-word">{item.reason}</p>
    </li>
  )
}

const cell = "border-b border-rule px-3 py-2.5 align-top max-sm:block max-sm:border-0 max-sm:px-0 max-sm:py-1"
const sounding = "border-l border-rule px-1.5 text-right max-sm:border-l-0 max-sm:text-left"

function Row({ row, rows, severities, open, onToggle }: { row: AuditRow; rows: AuditRow[]; severities: readonly (typeof SEVERITIES)[number][]; open: boolean; onToggle: () => void }) {
  const id = useId()
  const figures = row.review.figures
  const items = row.review.state === "kept" ? (row.review.carried ?? []) : []
  const named = Boolean(row.crossing?.project)
  const total = row.packages.total
  return (
    <>
      <tr className="max-sm:grid max-sm:grid-cols-4 max-sm:gap-x-2 max-sm:border-b max-sm:border-rule max-sm:py-3">
        <th scope="row" className={cn(cell, "text-left font-normal max-sm:order-1 max-sm:col-span-4")}>
          <Link
            to="/reports/$user/$importId"
            params={{ user: row.importer, importId: row.id }}
            className={cn("rounded-sm text-ink underline-offset-2 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2", named ? "text-[15px] font-semibold" : "font-mono text-[13px] wrap-break-word")}
          >
            {crossingName(row, rows)}
          </Link>
          <span className="mt-0.5 block text-[13px] text-muted">
            {row.ecosystem}
            {named || total > 0 ? (
              <>
                {" · "}
                <b className="font-semibold text-ink-2 tabular-nums">{COUNT.format(total)}</b>
                {total === 1 ? " package" : " packages"}
              </>
            ) : null}
          </span>
        </th>
        {figures ? (
          <>
            {severities.map((s) => {
              const i = SEVERITIES.indexOf(s)
              return (
                <td key={s} className={cn(cell, sounding, "max-sm:order-3")}>
                  <span className="sr-only sm:hidden">{`${s}: `}</span>
                  <Sounding before={figures.cvesBefore[i] ?? 0} after={figures.cvesAfter ? (figures.cvesAfter[i] ?? 0) : undefined} />
                </td>
              )
            })}
            <td className={cn(cell, "border-l border-rule px-2 max-sm:order-5 max-sm:col-span-2 max-sm:border-l-0 max-sm:text-right")}>
              {items.length > 0 ? (
                <button
                  type="button"
                  aria-expanded={open}
                  aria-controls={id}
                  onClick={onToggle}
                  className="-mx-1.5 inline-flex min-h-8 items-center gap-1 rounded-md px-1.5 text-left text-[13px] text-ink outline-none hover:bg-hover focus-visible:ring-2 focus-visible:ring-accent max-sm:min-h-11"
                >
                  <span>
                    <CarriedText words={carriedPieces(row)} />
                  </span>
                  <ChevronDown aria-hidden="true" className={cn("size-3.5 flex-none text-muted transition-transform duration-150 ease-out motion-reduce:transition-none", open && "rotate-180")} />
                </button>
              ) : (
                <span className="text-[13px] text-ink-2">
                  <CarriedText words={carriedPieces(row)} />
                </span>
              )}
              {signalsNotChecked(row) ? <span className="block text-[13px] text-muted">Signals not checked</span> : null}
            </td>
          </>
        ) : (
          <td colSpan={severities.length + 1} className={cn(cell, "border-l border-rule text-center text-[13px] text-muted max-sm:order-3 max-sm:col-span-4 max-sm:border-l-0 max-sm:text-left")}>
            {noFigures(row)}
          </td>
        )}
        <td className={cn(cell, "border-l border-rule px-2 text-[13px] text-ink [overflow-wrap:anywhere] max-sm:order-4 max-sm:col-span-2 max-sm:border-l-0")}>{row.importer}</td>
        <td className={cn(cell, "px-2 max-sm:order-2 max-sm:col-span-4")}>
          <Result row={row} />
        </td>
      </tr>
      {open ? (
        <tr className="max-sm:block">
          <td colSpan={severities.length + 4} className="px-0 pt-1 pb-3 max-sm:block">
            <ul id={id} className="rounded-lg border border-rule-2 bg-bg">
              {items.map((item, i) => (
                <Item key={i} item={item} ecosystem={row.ecosystem} />
              ))}
              {row.review.carriedMore ? <li className="border-t border-rule px-4 py-3 text-[13px] text-muted">{`and ${COUNT.format(row.review.carriedMore)} more, listed on the report`}</li> : null}
            </ul>
          </td>
        </tr>
      ) : null}
    </>
  )
}

/**
 * A month of every user's imports, newest first: each with its crossing, its known CVEs before and after by severity, what it
 * carried with a reason, its importer and its result; the head and the foot count only the imports complete in Nexus with figures.
 * Before the month is read, the problem or the wait shows in the table's place.
 */
export function AuditPage({ month, audit, readAt = 0, problem }: { month: string; audit?: Audit; readAt?: number; problem?: ReactNode }) {
  const brand = useBrand()
  const [said, setSaid] = useState("")
  const [opened, setOpened] = useState<string[]>([])
  // The head stays mounted while a month is read, so a pressed ‹ or › keeps the focus.
  if (!audit) {
    return (
      <>
        <AuditHead month={month} />
        <div className="mt-6">{problem}</div>
      </>
    )
  }
  const rows = [...audit.imports].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt) || (a.id < b.id ? 1 : -1))
  const unknown = rows.some((r) => (r.review.figures?.cvesBefore[4] ?? 0) > 0 || (r.review.figures?.cvesAfter?.[4] ?? 0) > 0)
  const severities = SEVERITIES.filter((s) => s !== "unknown" || unknown)
  const t = monthTotals(rows)
  const short = new Intl.DateTimeFormat("en-GB", { month: "long" }).format(new Date(`${month}-15T12:00:00`))

  const exportCsv = () => {
    const file = auditCsv({ instance: brand.name, month, audit: { ...audit, imports: rows }, origin: location.origin, timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone })
    const url = URL.createObjectURL(new Blob([file.text], { type: "text/csv;charset=utf-8" }))
    const link = document.createElement("a")
    link.href = url
    link.download = file.name
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 0)
    setSaid(`Saved ${file.name}`)
  }

  const head = "px-3 pt-2 pb-2 text-left align-bottom text-[13px] font-medium text-ink-2"
  return (
    <>
      <AuditHead
        month={month}
        audit={audit}
        aside={
          <div className="flex items-center gap-4 max-sm:w-full max-sm:flex-col-reverse max-sm:gap-2">
            <p className="text-sm text-muted">{asOf(readAt)}</p>
            <Button type="button" variant="outline" size="page" onClick={exportCsv} className="max-sm:h-11 max-sm:w-full">
              <Download aria-hidden="true" />
              Export CSV
            </Button>
          </div>
        }
      />
      <p role="status" className="sr-only">
        {said}
      </p>
      {rows.length === 0 ? (
        <div className="mt-6 rounded-xl border border-dashed border-rule-2 px-6 py-12 text-center">
          <p className="font-semibold text-ink">Nothing crossed this month</p>
        </div>
      ) : (
        <table className="mt-6 w-full table-fixed border-separate border-spacing-0 max-sm:block">
          <caption className="sr-only">{`Imports of ${monthName(month)}, newest first, with their known CVEs before and after by severity`}</caption>
          <colgroup className="max-sm:hidden">
            <col />
            {severities.map((s) => (
              <col key={s} className="w-[5.5rem]" />
            ))}
            <col className="w-28" />
            <col className="w-28" />
            <col className="w-30" />
          </colgroup>
          <thead className="sticky top-[52px] z-10 bg-bg max-sm:block">
            <tr className="max-sm:grid max-sm:grid-cols-4">
              <th scope="col" rowSpan={2} className={cn(head, "border-b border-rule-2 max-sm:hidden")}>
                <span className="flex flex-wrap items-baseline justify-between gap-x-4">
                  Crossing
                  <span className="font-normal text-muted">{`${short}, before → after`}</span>
                </span>
              </th>
              <th scope="colgroup" colSpan={severities.length} className={cn(head, "border-l border-rule pt-3 text-ink max-sm:col-span-4 max-sm:border-l-0 max-sm:px-0")}>
                <span className="inline-flex items-center gap-1.5">
                  Known CVEs
                  <Term id="cve" />
                  <span className="font-normal text-muted sm:hidden">{`${short}, before → after`}</span>
                </span>
              </th>
              <th scope="col" rowSpan={2} className={cn(head, "border-b border-l border-rule border-b-rule-2 px-2 max-sm:hidden")}>
                Carried with a reason
              </th>
              <th scope="col" rowSpan={2} className={cn(head, "border-b border-l border-rule border-b-rule-2 px-2 max-sm:hidden")}>
                Imported by
              </th>
              <th scope="col" rowSpan={2} className={cn(head, "border-b border-rule-2 px-2 max-sm:hidden")}>
                Result
              </th>
            </tr>
            <tr className="max-sm:grid max-sm:grid-cols-4 max-sm:border-b max-sm:border-rule-2">
              {severities.map((s) => {
                const i = SEVERITIES.indexOf(s)
                return (
                  <th key={s} scope="col" className={cn(head, "border-b border-l border-rule border-b-rule-2 px-1.5 text-right max-sm:block max-sm:border-0 max-sm:px-0 max-sm:text-left")}>
                    <SeverityMark severity={s} className="justify-end max-sm:justify-start" />
                    <span className="mt-1 block">
                      {t.before[i] === t.after[i] ? <span className="text-[19px] leading-tight font-semibold text-ink tabular-nums sm:whitespace-nowrap">{COUNT.format(t.after[i])}</span> : <Move before={t.before[i]} after={t.after[i]} size="total" className="justify-end" />}
                    </span>
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody className="max-sm:block">
            {rows.map((row) => (
              <Row
                key={`${row.importer}/${row.id}`}
                row={row}
                rows={rows}
                severities={severities}
                open={opened.includes(`${row.importer}/${row.id}`)}
                onToggle={() => {
                  const key = `${row.importer}/${row.id}`
                  setOpened((o) => (o.includes(key) ? o.filter((k) => k !== key) : [...o, key]))
                }}
              />
            ))}
          </tbody>
          <tfoot className="sticky bottom-(--tabbar-h) z-10 bg-canvas max-sm:block">
            <tr className="max-sm:grid max-sm:grid-cols-4 max-sm:gap-x-2 max-sm:border-t-2 max-sm:border-ink max-sm:px-3 max-sm:py-3">
              <th scope="row" className="border-t-2 border-ink px-3 py-3 text-left align-top font-normal max-sm:col-span-4 max-sm:block max-sm:border-0 max-sm:p-0">
                <span className="block text-[15px] font-semibold text-ink">{`${monthName(month)} total`}</span>
                <span className="block text-[13px] text-muted">{`${plural(t.imports, "import")} · ${plural(t.packages, "package")}`}</span>
              </th>
              {severities.map((s) => {
                const i = SEVERITIES.indexOf(s)
                return (
                  <td key={s} className="border-t-2 border-l border-ink border-l-rule px-1.5 py-3 text-right align-top max-sm:block max-sm:border-0 max-sm:px-0 max-sm:py-1 max-sm:text-left">
                    <span className="sr-only">{`${s}: `}</span>
                    <Change before={t.before[i]} after={t.after[i]} />
                  </td>
                )
              })}
              <td className="border-t-2 border-l border-ink border-l-rule px-2 py-3 align-top text-[13px] font-semibold text-ink max-sm:col-span-4 max-sm:block max-sm:border-0 max-sm:p-0 max-sm:py-1">
                <span className="block">
                  <CarriedText words={t.carried} />
                </span>
                {t.unchecked > 0 ? <span className="mt-1 block font-normal text-muted">{`${plural(t.unchecked, "import")} not checked`}</span> : null}
              </td>
              <td className="border-t-2 border-l border-ink border-l-rule px-2 py-3 align-top text-[13px] text-ink max-sm:col-span-2 max-sm:block max-sm:border-0 max-sm:p-0">
                <b className="font-semibold tabular-nums">{COUNT.format(t.people)}</b>
                {t.people === 1 ? " person" : " people"}
              </td>
              <td className="border-t-2 border-ink px-2 py-3 align-top text-[13px] text-muted max-sm:col-span-2 max-sm:block max-sm:border-0 max-sm:p-0">{`${plural(t.notCounted, "import")} not counted`}</td>
            </tr>
          </tfoot>
        </table>
      )}
      {audit.more > 0 || audit.damaged > 0 ? (
        <p className="mt-3 text-[13px] text-muted">
          {[audit.more > 0 ? `The newest ${COUNT.format(rows.length)} imports show; ${COUNT.format(audit.more)} more of this month are left out.` : "", audit.damaged > 0 ? `${plural(audit.damaged, "record")} of this month could not be read.` : ""].filter(Boolean).join(" ")}
        </p>
      ) : null}
    </>
  )
}
