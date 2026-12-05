import { EyeOff, List, TriangleAlert } from "lucide-react"
import { useId, useState } from "react"

import type { ExportRequest, ReasonNeed } from "@/api/projects"
import type { components } from "@/api/schema"
import { ReasonBand, ReasonRow } from "@/components/session/reasons-block"
import { VersionChange } from "@/components/session/review-panels"
import { VersionStrip } from "@/components/session/version-strip"
import { KIND_TERMS, SignalFacts } from "@/components/signals/signal-facts"
import { Term, type TermId } from "@/components/ui/term"
import { andList, nameOf, needKey } from "@/lib/addReview"
import { daysSince, dayWords, kindWords, orderSignalled, sourceWords, suites, type Signal } from "@/lib/signals"
import { cn } from "@/lib/utils"

export type Signalled = components["schemas"]["Signalled"]
type Reason = NonNullable<ExportRequest["reasons"]>[number]

export interface SignalsBandProps {
  /** The check's needs; the band reads those of kind signal. */
  needs: ReasonNeed[]
  /** The analysis's signalled packages, the record each need names. */
  signalled: Signalled[]
  /** The reasons the request carries. */
  reasons: Reason[]
  /** Opens Decide for a need, by its reason key. */
  onDecide: (key: string) => void
  /** Every package the analysis holds, when the record counts them. */
  total?: number
}

const COUNT = new Intl.NumberFormat("en-US")
const plural = (n: number, one: string, many: string) => `${COUNT.format(n)} ${n === 1 ? one : many}`
const MONTH = new Intl.DateTimeFormat("en-US", { month: "short", year: "numeric", timeZone: "UTC" })
const AGO = new Intl.RelativeTimeFormat("en-GB", { numeric: "auto" })
/** Names a group row lists before Show all. */
const GROUP_NAMES = 15

interface Item {
  key: string
  need: ReasonNeed
  members: Signalled[]
  name: string
  version: string
  published?: string
  signals: Signal[]
}

function itemOf(need: ReasonNeed, byKey: Map<string, Signalled>): Item {
  const members = need.dependencies.flatMap((key) => byKey.get(key) ?? [])
  const first = members[0]
  const name = need.group ? need.group.split(" ")[0] : nameOf(need.dependencies[0])
  const published = members.map((m) => m.published ?? "").sort().at(-1) || undefined
  return { key: needKey(need), need, members, name, version: first?.version ?? need.version, published, signals: first?.signals ?? [] }
}

/** The version this package moves from, as its own facts name it. */
function heldOf(s: Signalled): string | undefined {
  for (const signal of s.signals) {
    const f = signal.facts
    const held = f.before?.version ?? f.previous ?? f.earlier?.at(-1)?.to
    if (held) return held
  }
  return undefined
}

/** A publication in words: relative for a week at most, then its date. */
function whenWords(value: string, now = new Date()): string {
  const days = daysSince(value, now)
  return days >= 0 && days <= 7 ? AGO.format(-days, "day") : dayWords(value, now)
}

function strip(s: Signalled) {
  const dates = s.dates ?? []
  const source = s.signals[0] ? sourceWords(s.signals[0].source) : ""
  const published = s.published ? `Published ${whenWords(s.published)}${source ? ` on ${source}` : ""}` : ""
  const earlier = dates.length > 0 ? `${plural(dates.length, "earlier version", "earlier versions")} since ${MONTH.format(new Date(dates[0]))}` : ""
  return { dates, published: s.published ?? "", words: [published, earlier].filter(Boolean).join(" · ") }
}

/** The earlier versions of a package, newest first, from its New publisher's runs. */
function EarlierVersions({ runs }: { runs: NonNullable<Signal["facts"]["earlier"]> }) {
  const th = "py-1.5 pr-3 text-left text-xs font-semibold text-muted"
  const day = (d: string) => (d ? dayWords(d) : "")
  return (
    <table className="w-full text-[13px]">
      <thead>
        <tr>
          <th scope="col" className={th}>Earlier version</th>
          <th scope="col" className={th}>Published</th>
          <th scope="col" className={th}>Publisher</th>
          <th scope="col" className={th}>Provenance</th>
        </tr>
      </thead>
      <tbody>
        {[...runs].reverse().map((run, i) => (
          <tr key={`${run.from} ${i}`} className="border-t border-rule align-top">
            <td className="py-1.5 pr-3">
              <span className="block font-mono text-[12.5px] text-ink [font-variant-ligatures:none] [overflow-wrap:anywhere]">{run.count > 1 ? `${run.from} to ${run.to}` : run.from}</span>
              {run.count > 1 ? <span className="text-xs text-muted">{plural(run.count, "version", "versions")}</span> : null}
            </td>
            <td className="py-1.5 pr-3 text-ink-2">{!run.firstDate ? "Not dated" : run.firstDate === run.lastDate ? day(run.firstDate) : `${day(run.firstDate)} to ${day(run.lastDate)}`}</td>
            <td className="py-1.5 pr-3 font-mono text-[12.5px] text-ink-2 [overflow-wrap:anywhere]">{run.publisher}</td>
            <td className="py-1.5 text-ink-2 [overflow-wrap:anywhere]">{run.repository ? `${run.repository}${run.workflow ? ` · ${run.workflow}` : ""}` : "none"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function Facts({ item, terms, path }: { item: Item; terms: TermId[]; path?: string[] }) {
  const first = item.members[0]
  const shown = first ? strip(first) : undefined
  return (
    <div className="grid gap-1.5 px-3 pb-2.5 text-[13px]">
      <SignalFacts signals={item.signals} terms={terms} />
      {shown && shown.words ? <VersionStrip dates={shown.dates} published={shown.published} words={shown.words} /> : null}
      {path && path.length > 0 ? (
        // The strip's grid, so the path lines up with the words beside the strip.
        <div className="grid grid-cols-[minmax(9rem,max-content)_minmax(0,1fr)] gap-x-4 max-sm:grid-cols-1">
          <p className="col-start-2 text-xs text-muted [overflow-wrap:anywhere] max-sm:col-start-1">{`Pulled in by ${path.join(" › ")}`}</p>
        </div>
      ) : null}
    </div>
  )
}

function GroupNames({ names }: { names: string[] }) {
  const [all, setAll] = useState(false)
  const shown = all ? names : names.slice(0, GROUP_NAMES)
  return (
    <div>
      <ul className="grid grid-cols-3 gap-x-5 max-sm:grid-cols-1">
        {shown.map((name) => (
          <li key={name} data-group-member className="border-b border-rule py-1 text-[13px] font-medium text-ink [overflow-wrap:anywhere]">
            {name}
          </li>
        ))}
      </ul>
      {names.length > GROUP_NAMES ? (
        <button
          type="button"
          aria-expanded={all}
          onClick={() => setAll((was) => !was)}
          className="mt-2 inline-flex min-h-8 items-center gap-1.5 rounded-md border border-rule px-2.5 text-xs font-semibold text-ink [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"
        >
          <List aria-hidden="true" className="size-3.5" />
          {all ? `Show the first ${GROUP_NAMES}` : `Show all ${plural(names.length, "package", "packages")}`}
        </button>
      ) : null}
    </div>
  )
}

function SignalRow({ item, text, terms, onDecide }: { item: Item; text?: string; terms: TermId[]; onDecide: (key: string) => void }) {
  if (item.need.group) {
    const direct = item.members.filter((m) => m.direct).length
    const only = <T,>(values: T[]) => (values.length > 0 && values.every((v) => v === values[0]) ? values[0] : undefined)
    const version = only(item.members.map((m) => m.version))
    const held = version ? only(item.members.map(heldOf)) : undefined
    return (
      <ReasonRow
        text={text}
        label={item.name}
        action="Decide"
        onAction={() => onDecide(item.key)}
        more={{ label: `Packages of ${item.name}`, content: <GroupNames names={item.need.dependencies.map(nameOf)} /> }}
        below={<Facts item={item} terms={terms} />}
      >
        <p className="flex flex-wrap items-baseline gap-x-1.5">
          <span data-reason-name className="font-semibold text-ink [overflow-wrap:anywhere]">
            {item.name}
          </span>
          <span className="text-[13px] text-ink-2">{plural(item.need.dependencies.length, "package", "packages")}</span>
        </p>
        {held && version ? (
          <p>
            <VersionChange before={held} after={version} />
          </p>
        ) : version ? (
          <p className="font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none] [overflow-wrap:anywhere]">{version}</p>
        ) : null}
        <p className="text-[13px] text-muted">{`${COUNT.format(direct)} direct, ${COUNT.format(item.need.dependencies.length - direct)} hidden`}</p>
      </ReasonRow>
    )
  }
  const first = item.members[0]
  const held = first ? heldOf(first) : undefined
  const runs = item.signals.find((s) => s.kind === "new-publisher")?.facts.earlier ?? []
  const hidden = first ? !first.direct : false
  return (
    <ReasonRow
      text={text}
      label={item.name}
      action="Decide"
      onAction={() => onDecide(item.key)}
      more={runs.length > 0 ? { label: `Earlier versions of ${item.name}`, content: <EarlierVersions runs={runs} />, ruled: true } : undefined}
      below={<Facts item={item} terms={terms} path={hidden ? first?.path : undefined} />}
    >
      <p className="flex flex-wrap items-baseline gap-x-1.5">
        <span data-reason-name className="font-semibold text-ink [overflow-wrap:anywhere]">
          {item.name}
        </span>
        {held ? <VersionChange before={held} after={item.version} /> : <span className="font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none] [overflow-wrap:anywhere]">{item.version}</span>}
      </p>
      {first ? (
        <p className="inline-flex items-center gap-1.5 text-[13px] text-muted">
          {hidden ? <EyeOff aria-hidden="true" className="size-3.5 flex-none" /> : null}
          {hidden ? "Hidden dependency" : "Direct dependency"}
        </p>
      ) : null}
    </ReasonRow>
  )
}

/** The packages whose facts the registry did not answer: listed with what was not read, no reason asked. */
function Unread({ rows }: { rows: Signalled[] }) {
  const id = useId()
  return (
    <div role="group" aria-labelledby={id} className="border-t border-rule px-4 py-2.5">
      <h2 id={id} className="text-[13px] font-semibold text-ink">
        {`Signals not available for ${plural(rows.length, "package", "packages")}`}
      </h2>
      <ul className="mt-1 grid gap-1 text-[13px]">
        {rows.map((s) => (
          <li key={s.name} className="flex flex-wrap items-baseline gap-x-1.5">
            <span className="font-medium text-ink [overflow-wrap:anywhere]">{s.name}</span>
            <span className="font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none] [overflow-wrap:anywhere]">{s.version}</span>
            <span className="text-muted [overflow-wrap:anywhere]">{`Not read: ${(s.notRead ?? []).join(", ")}.`}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** The packages with facts not read, one per name: its versions in the order read, what was not read merged. */
function unreadOf(signalled: Signalled[]): Signalled[] {
  const byName = new Map<string, Signalled>()
  for (const s of signalled) {
    if (s.signals.length > 0 || (s.notRead?.length ?? 0) === 0) continue
    const seen = byName.get(s.name)
    byName.set(s.name, seen ? { ...seen, version: `${seen.version}, ${s.version}`, notRead: [...new Set([...(seen.notRead ?? []), ...(s.notRead ?? [])])] } : s)
  }
  return [...byName.values()]
}

/** True when the band has a row to show. */
export function signalsShown({ needs, signalled }: Pick<SignalsBandProps, "needs" | "signalled">): boolean {
  return needs.some((n) => n.kind === "signal") || unreadOf(signalled).length > 0
}

/**
 * The Signals band: one row per reason the check asks for a signalled package, a group of one scope as one row,
 * worst first in suites that count packages, each with its facts, its versions and what pulls it in. The needs
 * come from the server's check; the page adds no rule of its own.
 */
export function SignalsBand({ needs, signalled, reasons, onDecide, total }: SignalsBandProps) {
  const id = useId()
  if (!signalsShown({ needs, signalled })) return null
  const byKey = new Map(signalled.map((s) => [`${s.name}@${s.version}`, s]))
  const items = orderSignalled(needs.filter((n) => n.kind === "signal").map((n) => itemOf(n, byKey)))
  const textOf = (item: Item) => reasons.find((r) => r.kind === "signal" && needKey(r) === item.key)?.text
  const size = (item: Item) => Math.max(1, item.members.length)
  const packages = items.reduce((sum, item) => sum + size(item), 0)
  const signals = items.reduce((sum, item) => sum + item.signals.length * size(item), 0)
  const carried = items.filter((item) => item.need.covered).length
  const unread = unreadOf(signalled)
  // Each kind's term is defined at its first row on screen.
  const defined = new Set<TermId>()
  const termsOf = (item: Item) => {
    const fresh = item.signals.flatMap((s) => KIND_TERMS[s.kind] ?? []).filter((t) => !defined.has(t))
    for (const t of fresh) defined.add(t)
    return fresh
  }

  return (
    <div role="group" aria-labelledby={`${id}-signals`} data-signals-band>
      {items.length > 0 ? (
        <>
          <ReasonBand tone="warn">
            <TriangleAlert aria-hidden="true" className="size-4 flex-none text-warn" />
            <p id={`${id}-signals`} className="text-[13px] text-ink-2">
              <span className="figure text-ink">{plural(signals, "signal", "signals")}</span>
              {` in ${COUNT.format(packages)}${total !== undefined ? ` of ${plural(total, "package", "packages")}` : packages === 1 ? " package" : " packages"}`}
              {carried > 0 ? `, carried with ${plural(carried, "reason", "reasons")}` : ""}
            </p>
            <Term id="signals" />
          </ReasonBand>
          {suites(items).map((suite) => {
            const rows = [...suite.rows.filter((item) => !item.need.covered), ...suite.rows.filter((item) => item.need.covered)]
            const count = rows.reduce((sum, item) => sum + size(item), 0)
            const kinds = rows[0].signals.length
            return (
              <div key={suite.label} className="border-b border-rule last:border-b-0">
                <h2 className="px-4 pt-2.5 text-[13px] font-semibold text-ink">{`${plural(count, "package", "packages")} with ${plural(kinds, "signal", "signals")}`}</h2>
                <ul className="flex flex-col gap-1.5 p-1.5">
                  {rows.map((item) => (
                    <SignalRow key={item.key} item={item} text={textOf(item)} terms={termsOf(item)} onDecide={onDecide} />
                  ))}
                </ul>
              </div>
            )
          })}
        </>
      ) : (
        <span id={`${id}-signals`} className="sr-only">
          Signals
        </span>
      )}
      {unread.length > 0 ? <Unread rows={unread} /> : null}
    </div>
  )
}

/** What Decide states of a signal need, by its reason key: the package or the group, and its signals in words. */
export function signalDecision(key: string, needs: ReasonNeed[], signalled: Signalled[]) {
  const need = needs.find((n) => n.kind === "signal" && needKey(n) === key)
  if (!need) return undefined
  const item = itemOf(need, new Map(signalled.map((s) => [`${s.name}@${s.version}`, s])))
  const account = item.signals.find((s) => s.kind === "new-publisher")?.facts.publisher
  const kinds = [...new Set(item.signals.map((s) => kindWords(s.kind)))]
  const fact = need.group
    ? `${plural(need.dependencies.length, "package", "packages")} of ${item.name} have a new publisher${account ? `, ${account}` : ""}.`
    : `${item.name} ${item.version} has ${kinds.length > 0 ? andList(kinds) : "a signal"}.`
  const publisher = account ? { state: "named" as const, name: account } : { state: "not-available" as const }
  return { name: item.name, version: need.group ? "" : item.version, fact, publisher }
}

/** The band in its own frame, for a Review whose other reasons are not in ReasonsBlock. */
export function SignalsSection(props: SignalsBandProps & { className?: string }) {
  if (!signalsShown(props)) return null
  return (
    <section aria-label="Signals" className={cn("mb-3 overflow-hidden rounded-xl border border-rule bg-bg", props.className)}>
      <SignalsBand {...props} />
    </section>
  )
}
