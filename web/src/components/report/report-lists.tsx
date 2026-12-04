import { ArrowRight, ArrowUpRight, ChevronDown, ChevronsUp, Circle, CircleAlert, CircleCheck, Columns2, Diamond, Minus, PackageMinus, PackagePlus, PackageX, Triangle, TriangleAlert, Unplug } from "lucide-react"
import { useId, useState, type ReactNode } from "react"

import { Button } from "@/components/ui/button"
import { factWords, KIND_TERMS } from "@/components/signals/signal-facts"
import { Term, type TermId } from "@/components/ui/term"
import type { components } from "@/import/api/schema"
import { dayWords, kindWords, sourceWords } from "@/lib/signals"
import { cn } from "@/lib/utils"

type SignedReview = components["schemas"]["SignedReview"]

const COUNT = new Intl.NumberFormat("en-US")
const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const
const plural = (n: number, one: string, many = `${one}s`) => `${COUNT.format(n)} ${n === 1 ? one : many}`

// A group of the changes lists this many rows before Show all.
const FIRST = 15
// A dependency's CVE ids show inline up to this many, else behind a button.
const IDS_INLINE = 4

// The review screen's marks: a shape and a word, so a severity never rests on its colour alone.
const LOOK: Record<(typeof SEVERITIES)[number], { icon: typeof Circle; tone: string; fill: boolean }> = {
  critical: { icon: Diamond, tone: "text-sev-critical", fill: true },
  high: { icon: Triangle, tone: "text-sev-high", fill: true },
  medium: { icon: Circle, tone: "text-sev-medium", fill: true },
  low: { icon: Circle, tone: "text-sev-low", fill: false },
  unknown: { icon: Circle, tone: "text-faint", fill: false },
}

/** A severity's shape and word, with a count in front when there is one: "3 high". */
export function SeverityMark({ severity, count, className }: { severity: (typeof SEVERITIES)[number]; count?: number; className?: string }) {
  const look = LOOK[severity]
  const Icon = look.icon
  return (
    <span className={cn("inline-flex items-center gap-1 text-[13px] font-medium whitespace-nowrap", look.tone, className)}>
      <Icon aria-hidden="true" className="size-2.5 flex-none" fill={look.fill ? "currentColor" : "none"} strokeWidth={look.fill ? 1 : 2.5} />
      {count === undefined ? severity : `${COUNT.format(count)} ${severity}`}
    </span>
  )
}

/** A vector's counts by severity, worst first, or 0 when it holds none. */
function SeverityCounts({ vector }: { vector: number[] }) {
  const entries = SEVERITIES.map((severity, i) => ({ severity, count: vector[i] ?? 0 })).filter((e) => e.count > 0)
  if (entries.length === 0) return <span className="text-[13px] text-muted">0</span>
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
      {entries.map((e) => (
        <SeverityMark key={e.severity} severity={e.severity} count={e.count} />
      ))}
    </span>
  )
}

function From({ from, to }: { from: string; to: string }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-x-1 font-mono text-xs [overflow-wrap:anywhere]">
      <span className="text-muted">{from}</span>
      <ArrowRight aria-hidden="true" className="size-3 flex-none text-muted" />
      <span className="sr-only"> to </span>
      <span className="font-semibold text-ink">{to}</span>
    </span>
  )
}

function Reason({ text }: { text: string }) {
  return <p className="max-w-[78ch] text-sm text-ink [overflow-wrap:anywhere]">{`“${text}”`}</p>
}

function Block({ tone, icon, heading, after, children }: { tone: "warn" | "info"; icon: ReactNode; heading: ReactNode; after?: ReactNode; children: ReactNode }) {
  const id = useId()
  return (
    <section aria-labelledby={id} className={cn("mt-3 overflow-hidden rounded-xl border bg-bg", tone === "warn" ? "border-warn-line" : "border-info-line")}>
      <div className={cn("flex flex-wrap items-center gap-x-2 gap-y-1 px-4 py-2.5", tone === "warn" ? "tinted-warn" : "tinted-info")}>
        {icon}
        <h3 id={id} className="text-sm text-ink">
          {heading}
        </h3>
        {after}
      </div>
      {children}
    </section>
  )
}

/** The leading major number of a version, or undefined when it has none. */
function majorOf(version: string): number | undefined {
  const m = /^v?(\d+)/.exec(version.trim())
  return m ? Number(m[1]) : undefined
}

type LeftRow = { dependency: string; version: string; counts: number[]; ids: string[]; fixes: string[]; reasons: string[] }

/** The CVEs left grouped by dependency and version, worst first: by critical, then high, medium, low and unknown counts. */
export function leftRows(left: SignedReview["left"]): LeftRow[] {
  const rows = new Map<string, LeftRow>()
  for (const cve of left) {
    const key = `${cve.dependency}@${cve.version}`
    const row = rows.get(key) ?? { dependency: cve.dependency, version: cve.version, counts: [0, 0, 0, 0, 0], ids: [], fixes: [], reasons: [] }
    const i = SEVERITIES.indexOf(cve.severity.toLowerCase() as (typeof SEVERITIES)[number])
    row.counts[i < 0 ? 4 : i]++
    if (!row.ids.includes(cve.id)) row.ids.push(cve.id)
    if (cve.fixedIn && !row.fixes.includes(cve.fixedIn)) row.fixes.push(cve.fixedIn)
    if (cve.reason && !row.reasons.includes(cve.reason)) row.reasons.push(cve.reason)
    rows.set(key, row)
  }
  const worse = (a: LeftRow, b: LeftRow) => {
    for (let i = 0; i < 5; i++) if (a.counts[i] !== b.counts[i]) return b.counts[i] - a.counts[i]
    return `${a.dependency}@${a.version}`.localeCompare(`${b.dependency}@${b.version}`)
  }
  return [...rows.values()].sort(worse)
}

function Ids({ ids }: { ids: string[] }) {
  const [open, setOpen] = useState(false)
  const listId = useId()
  const folded = ids.length > IDS_INLINE
  return (
    <div className="grid gap-1.5">
      {folded ? (
        <Button type="button" variant="outline" size="sm" className="w-fit" aria-expanded={open} aria-controls={listId} onClick={() => setOpen((was) => !was)}>
          {open ? "Hide the ids" : `Show the ${COUNT.format(ids.length)} ids`}
        </Button>
      ) : null}
      {!folded || open ? (
        <ul id={listId} className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-xs text-muted">
          {ids.map((id) => (
            <li key={id}>{id}</li>
          ))}
        </ul>
      ) : (
        <span id={listId} hidden />
      )}
    </div>
  )
}

/** Every CVE the review leaves, one row per dependency and version, worst first, with the fix or the reason it was carried. */
export function CvesLeft({ left, kept = [] }: { left: SignedReview["left"]; kept?: SignedReview["kept"] }) {
  const rows = leftRows(left)
  const unknown = rows.some((r) => r.counts[4] > 0)
  const shown = SEVERITIES.filter((s) => s !== "unknown" || unknown)
  const cell = "px-3 py-2 align-top first:pl-4 last:pr-4"
  return (
    <Block
      tone="warn"
      icon={<CircleAlert aria-hidden="true" className="size-4 flex-none text-warn" />}
      heading={
        <>
          <b className="font-semibold">{`${plural(left.length, "known CVE")} left`}</b>
          {` in ${plural(rows.length, "package")}`}
        </>
      }
    >
      <div>
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="border-b border-rule text-left text-xs font-medium text-muted">
              <th scope="col" className={cn(cell, "font-medium")}>
                Package
              </th>
              {shown.map((s) => (
                <th key={s} scope="col" className={cn(cell, "font-medium max-sm:hidden")}>
                  <SeverityMark severity={s} className="text-xs" />
                </th>
              ))}
              <th scope="col" className={cn(cell, "font-medium")}>
                Fixed in
              </th>
            </tr>
          </thead>
          {rows.map((r) => {
            const major = majorOf(r.version)
            return (
              <tbody key={`${r.dependency}@${r.version}`} data-dependency={`${r.dependency}@${r.version}`} className="border-t border-rule first-of-type:border-t-0">
                <tr>
                  <td className={cn(cell, "pt-3 [overflow-wrap:anywhere]")}>
                    <span className="font-semibold text-ink">{r.dependency}</span> <span className="font-mono text-xs text-ink-2">{r.version}</span>
                    {/* A phone has no room for a column per severity: the counts follow the name. */}
                    <span className="mt-1 block sm:hidden">
                      <SeverityCounts vector={r.counts} />
                    </span>
                  </td>
                  {shown.map((s) => {
                    const n = r.counts[SEVERITIES.indexOf(s)]
                    return (
                      <td key={s} className={cn(cell, "pt-3 tabular-nums max-sm:hidden", n > 0 ? "font-semibold text-ink" : "text-muted")}>
                        {COUNT.format(n)}
                      </td>
                    )
                  })}
                  <td className={cn(cell, "pt-3 text-[13px]")}>
                    {r.fixes.length === 0 ? (
                      <span className="text-muted">No fixed version</span>
                    ) : (
                      r.fixes.map((fix) => {
                        const next = major !== undefined && (majorOf(fix) ?? major) > major
                        return (
                          <span key={fix} className="block [overflow-wrap:anywhere]">
                            <span className="font-mono text-xs font-semibold text-ink">{fix}</span>
                            {next ? <span className="text-muted"> its next major</span> : null}
                          </span>
                        )
                      })
                    )}
                  </td>
                </tr>
                <tr>
                  <td className={cn(cell, "pt-0 pb-3")}>
                    <Ids ids={r.ids} />
                  </td>
                  <td colSpan={shown.length + 1} className={cn(cell, "pt-0 pb-3")}>
                    {r.reasons.map((reason) => (
                      <Reason key={reason} text={reason} />
                    ))}
                    {r.reasons.length === 0 && kept.some((k) => k.name === r.dependency) ? (
                      <span className="inline-flex items-center gap-1.5 text-[13px] text-muted">
                        <Columns2 aria-hidden="true" className="size-3.5 flex-none" />
                        Kept on its major
                      </span>
                    ) : null}
                  </td>
                </tr>
              </tbody>
            )
          })}
        </table>
      </div>
    </Block>
  )
}

/** Each major jump with its family, its package count and its reason in full; Changes lists the packages. */
export function Jumps({ jumps }: { jumps: SignedReview["jumps"] }) {
  return (
    <Block tone="info" icon={<ChevronsUp aria-hidden="true" className="size-4 flex-none text-info" />} heading={<>{"Major jumps, carried with "}<b className="font-semibold">{plural(jumps.length, "reason")}</b></>} after={<Term id="major-jump" />}>
      <ul>
        {jumps.map((j, i) => (
          <li key={i} data-jump className="grid gap-x-6 gap-y-2 border-t border-rule px-4 py-3 first:border-t-0 sm:grid-cols-[minmax(10rem,14rem)_1fr]">
            <div className="min-w-0">
              <p className="font-semibold text-ink [overflow-wrap:anywhere]">{j.family ?? j.packages[0]?.name}</p>
              <p className="text-xs text-muted">{plural(j.packages.length, "package")}</p>
            </div>
            <Reason text={j.reason} />
          </li>
        ))}
      </ul>
    </Block>
  )
}

/** Each yanked release the archive carries, with the index's reason when it gave one and the reason it was carried. */
export function Yanked({ yanked }: { yanked: NonNullable<SignedReview["yanked"]> }) {
  return (
    <Block tone="warn" icon={<PackageMinus aria-hidden="true" className="size-4 flex-none text-warn" />} heading={<><b className="font-semibold">{plural(yanked.length, "yanked release")}</b>{" carried with a reason"}</>} after={<Term id="yanked" />}>
      <ul>
        {yanked.map((y) => (
          <li key={`${y.dependency}@${y.version}`} data-yanked className="grid gap-x-6 gap-y-1 border-t border-rule px-4 py-3 first:border-t-0 sm:grid-cols-[minmax(10rem,14rem)_1fr]">
            <p className="min-w-0 [overflow-wrap:anywhere]">
              <span className="font-semibold text-ink">{y.dependency}</span> <span className="font-mono text-xs text-ink-2">{y.version}</span>
            </p>
            <div className="grid gap-1">
              {y.indexReason ? <p className="text-[13px] text-muted [overflow-wrap:anywhere]">{`The index says: ${y.indexReason}`}</p> : null}
              <Reason text={y.reason} />
            </div>
          </li>
        ))}
      </ul>
    </Block>
  )
}

/** Each peer conflict an add carries: the package and its version, the peer's range and the project's version, and the reason in full. */
export function PeerConflicts({ peers }: { peers: NonNullable<SignedReview["peers"]> }) {
  return (
    <Block tone="warn" icon={<Unplug aria-hidden="true" className="size-4 flex-none text-warn" />} heading={<><b className="font-semibold">{plural(peers.length, "peer conflict")}</b>{" carried with a reason"}</>}>
      <ul>
        {peers.map((p, i) => (
          <li key={i} data-peer className="grid gap-x-6 gap-y-1 border-t border-rule px-4 py-3 first:border-t-0 sm:grid-cols-[minmax(10rem,14rem)_1fr]">
            <div className="min-w-0 [overflow-wrap:anywhere]">
              <p>
                <span className="font-semibold text-ink">{p.dependency}</span> <span className="font-mono text-xs text-ink-2">{p.version}</span>
              </p>
              <p className="text-[13px] text-muted">
                {"peer "}
                <span className="text-ink-2">{p.peer}</span> <span className="font-mono text-xs">{p.range}</span>
                {", project "}
                <span className="font-mono text-xs text-ink-2">{p.projectVersion}</span>
              </p>
            </div>
            <Reason text={p.reason} />
          </li>
        ))}
      </ul>
    </Block>
  )
}

/** Each dependency the archive does not carry: its version, the host that did not hold it, and the reason in full, 15 then Show all. */
export function NotInArchive({ missing }: { missing: NonNullable<SignedReview["missing"]> }) {
  const [open, setOpen] = useState(false)
  const listId = useId()
  const shown = open ? missing : missing.slice(0, FIRST)
  return (
    <Block tone="warn" icon={<PackageX aria-hidden="true" className="size-4 flex-none text-warn" />} heading={<><b className="font-semibold">Not in this archive</b>{`, ${plural(missing.length, "dependency", "dependencies")}`}</>}>
      <ul id={listId}>
        {shown.map((m, i) => (
          <li key={i} data-missing className="grid gap-x-6 gap-y-1 border-t border-rule px-4 py-3 first:border-t-0 sm:grid-cols-[minmax(10rem,14rem)_1fr]">
            <div className="min-w-0 [overflow-wrap:anywhere]">
              <p>
                <span className="font-semibold text-ink">{m.dependency}</span> <span className="font-mono text-xs text-ink-2">{m.version}</span>
              </p>
              <p className="text-[13px] text-muted">{`Not on ${m.registry}`}</p>
            </div>
            <Reason text={m.reason} />
          </li>
        ))}
      </ul>
      {missing.length > FIRST ? (
        <div className="border-t border-rule px-4 py-2.5">
          <Button type="button" variant="outline" size="sm" aria-expanded={open} aria-controls={listId} onClick={() => setOpen((was) => !was)}>
            {open ? "Show fewer" : `Show all ${COUNT.format(missing.length)}`}
          </Button>
        </div>
      ) : null}
    </Block>
  )
}

/** A row group of a Group's table: its rows, under a rowgroup header when it has one. */
type Body = { key: string; head?: ReactNode; rows: ReactNode[] }

function Group({ icon, count, one, many, head, rows, bodies, aside, total }: { icon: ReactNode; count: number; one: string; many: string; head?: string[]; rows?: ReactNode[]; bodies?: Body[]; aside?: ReactNode; total?: number }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const bodyId = useId()
  const listed = bodies ? (bodies.some((b) => b.rows.length > 0) ? bodies : undefined) : rows && rows.length > 0 ? [{ key: "rows", rows }] : undefined
  // Show all counts rows of packages; a rowgroup header names none.
  const size = listed ? listed.reduce((n, b) => n + b.rows.length, 0) : 0
  const shown: Body[] = []
  let left = open ? size : FIRST
  for (const b of listed ?? []) {
    if (left <= 0) break
    shown.push({ ...b, rows: b.rows.slice(0, left) })
    left -= b.rows.length
  }
  return (
    <section aria-labelledby={id} className="border-t border-rule first:border-t-0">
      <div className="flex items-center gap-3 px-4 py-3">
        {icon}
        <h3 id={id} className="text-sm text-ink-2">
          <b className="font-semibold text-ink">{plural(count, "package")}</b>
          {` ${count === 1 ? one : many}`}
        </h3>
        {aside ? <span className="ml-auto text-[13px] text-muted">{aside}</span> : null}
      </div>
      {listed && head ? (
        <div className="relative overflow-x-auto px-4 pb-3">
          <table id={bodyId} className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b border-rule text-left text-xs text-muted">
                {head.map((h) => (
                  <th key={h} scope="col" className="py-1.5 pr-4 font-medium">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            {shown.map((b) => (
              <tbody key={b.key}>
                {b.head}
                {b.rows}
              </tbody>
            ))}
          </table>
          {size > FIRST ? (
            <Button type="button" variant="outline" size="sm" className="mt-2.5" aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen((was) => !was)}>
              {open ? "Show fewer" : `Show all ${COUNT.format(total ?? size)}`}
            </Button>
          ) : null}
        </div>
      ) : null}
    </section>
  )
}

const td = "border-b border-rule py-1.5 pr-4 align-top [overflow-wrap:anywhere]"

/** The direct dependencies the review moved, kept or left as they were, each group with its count. */
export function Changes({ review }: { review: SignedReview }) {
  return (
    <div className="overflow-hidden rounded-xl border border-rule-2 bg-bg">
      {review.jumps.length > 0 ? (
        <Group
          icon={<ChevronsUp aria-hidden="true" className="size-4 flex-none text-info" />}
          count={review.jumps.reduce((n, j) => n + j.packages.length, 0)}
          one="on a major jump"
          many="on a major jump"
          aside={`in ${plural(review.jumps.length, "family", "families")}`}
          head={["Package", "Version"]}
          rows={review.jumps.flatMap((j, i) => [
            <tr key={`family-${i}`}>
              <th scope="rowgroup" colSpan={2} className={cn(td, "pt-3 text-left font-normal text-muted")}>
                <b className="font-semibold text-ink">{j.family ?? j.packages[0]?.name}</b>
                {` · ${plural(j.packages.length, "package")}`}
              </th>
            </tr>,
            ...j.packages.map((p) => (
              <tr key={`${i}-${p.name}`}>
                <td className={cn(td, "text-ink")}>{p.name}</td>
                <td className={td}>
                  <From from={p.from} to={p.to} />
                </td>
              </tr>
            )),
          ])}
        />
      ) : null}
      <Group
        icon={<ArrowUpRight aria-hidden="true" className="size-4 flex-none text-ink-2" />}
        count={review.updates.length}
        one="updated"
        many="updated"
        head={["Package", "Version", "Known CVEs fixed"]}
        rows={review.updates.map((u) => (
          <tr key={u.name}>
            <td className={cn(td, "text-ink")}>{u.name}</td>
            <td className={td}>
              <From from={u.from} to={u.to} />
            </td>
            <td className={td}>
              <SeverityCounts vector={u.fixed} />
            </td>
          </tr>
        ))}
      />
      <Group
        icon={<Columns2 aria-hidden="true" className="size-4 flex-none text-ink-2" />}
        count={review.kept.length}
        one="kept on its major"
        many="kept on their major"
        head={["Package", "Version", "Outside its line"]}
        rows={review.kept.map((k) => (
          <tr key={k.name}>
            <td className={cn(td, "text-ink")}>{k.name}</td>
            <td className={cn(td, "font-mono text-xs")}>{k.version}</td>
            <td className={cn(td, "font-mono text-xs font-semibold")}>{k.jump}</td>
          </tr>
        ))}
      />
      <Group icon={<Minus aria-hidden="true" className="size-4 flex-none text-ink-2" />} count={review.unchanged} one="unchanged" many="unchanged" />
    </div>
  )
}

/** The packages an add brought, each with its version, and the hidden ones under the package that brings them. */
export function PackagesAdded({ added }: { added: NonNullable<SignedReview["added"]> }) {
  const named = added.filter((a) => !a.via)
  const byVia = new Map<string, typeof added>()
  for (const h of added) {
    if (!h.via) continue
    const rows = byVia.get(h.via)
    if (rows) rows.push(h)
    else byVia.set(h.via, [h])
  }
  const hidden = added.length - named.length
  const under = (via: string, key: string): Body[] => {
    const rows = byVia.get(via)
    if (!rows) return []
    byVia.delete(via)
    return [
      {
        key: `via-${key}`,
        head: (
          <tr>
            <th scope="rowgroup" colSpan={2} className={cn(td, "pt-3 text-left font-normal text-muted")}>
              {"via "}
              <b className="font-semibold text-ink">{via}</b>
              {` · ${plural(rows.length, "package")}`}
            </th>
          </tr>
        ),
        rows: rows.map((h, i) => (
          <tr key={i}>
            <td className={cn(td, "pl-4 text-ink")}>{h.name}</td>
            <td className={cn(td, "font-mono text-xs")}>{h.version}</td>
          </tr>
        )),
      },
    ]
  }
  const bodies: Body[] = named.flatMap((n, i) => [
    {
      key: `named-${i}`,
      rows: [
        <tr key={0}>
          <td className={cn(td, "text-ink")}>{n.name}</td>
          <td className={cn(td, "font-mono text-xs")}>{n.version}</td>
        </tr>,
      ],
    },
    ...under(n.name, `named-${i}`),
  ])
  // A hidden package whose package is not in the list still shows, under its own via, after the named ones.
  for (const [i, via] of [...byVia.keys()].entries()) bodies.push(...under(via, `stray-${i}`))
  return (
    <div className="overflow-hidden rounded-xl border border-rule-2 bg-bg">
      <Group
        icon={<PackagePlus aria-hidden="true" className="size-4 flex-none text-ink-2" />}
        count={named.length}
        one="added"
        many="added"
        aside={hidden > 0 ? `and ${plural(hidden, "hidden package")}` : undefined}
        head={["Package", "Version"]}
        total={added.length}
        bodies={bodies}
      />
    </div>
  )
}

type Signalled = NonNullable<SignedReview["signals"]>[number]
type SignedSignal = Signalled["signals"][number]
type SignedPin = NonNullable<SignedReview["pins"]>[number]

// The signals block lists this many packages before Show all.
const FIRST_SIGNALLED = 20

/** The names from a direct dependency to a hidden package's parent, as the review signed them. */
function Via({ path }: { path?: string[] }) {
  if (!path || path.length === 0) return null
  return <p className="text-[13px] text-ink-2 [overflow-wrap:anywhere]">{`via ${path.join(" › ")}`}</p>
}

/** What the signed facts say of the versions before: each run of one publisher, then the last attestation. */
function Evidence({ signals }: { signals: SignedSignal[] }) {
  const runs = signals.find((s) => s.kind === "new-publisher")?.facts.earlier ?? []
  const before = signals.find((s) => s.kind === "provenance-gone")?.facts.before
  const th = "py-1.5 pr-4 text-left text-xs font-medium text-muted"
  const td = "py-1.5 pr-4 align-top [overflow-wrap:anywhere]"
  const attested = before
    ? ([
        ["Version", before.version],
        ["Published", before.published ? dayWords(before.published) : undefined],
        ["Built by", before.builtBy],
        ["Repository", before.repository],
        ["Workflow", before.workflow],
        ["Ref", before.ref],
        ["Public log entry", before.logIndex !== undefined ? String(before.logIndex) : undefined],
        ["Statement sha256", before.statement],
      ].filter(([, value]) => value) as [string, string][])
    : []
  return (
    <div className="mt-2 grid gap-2 border-t border-rule pt-2 text-[13px]">
      {runs.length > 0 ? (
        <table className="w-full border-collapse">
          <thead>
            <tr className="border-b border-rule">
              <th scope="col" className={th}>Versions</th>
              <th scope="col" className={th}>Published by</th>
              <th scope="col" className={th}>Attestation</th>
              <th scope="col" className={th}>Published</th>
            </tr>
          </thead>
          <tbody>
            {[...runs].reverse().map((run) => (
              <tr key={`${run.from} ${run.to}`} className="border-b border-rule last:border-b-0">
                <td className={td}>
                  <span className="block font-mono text-xs text-ink">{run.from === run.to ? run.from : `${run.from} to ${run.to}`}</span>
                  <span className="block text-xs text-muted">{plural(run.count, "version")}</span>
                </td>
                <td className={cn(td, "font-mono text-xs text-ink")}>{run.publisher}</td>
                <td className={cn(td, "text-xs text-ink-2")}>{run.repository ? [run.repository, run.workflow].filter(Boolean).join(" · ") : "None"}</td>
                <td className={cn(td, "text-xs text-ink-2")}>{[run.firstDate, run.lastDate].filter(Boolean).map((d) => dayWords(d)).filter((d, i, all) => all.indexOf(d) === i).join(" to ") || "Not dated"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      {attested.length > 0 ? (
        <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
          {attested.map(([label, value]) => (
            <div key={label} className="contents">
              <dt className="text-muted">{label === "Version" ? "Last attestation" : label}</dt>
              <dd className="font-mono text-ink-2 [overflow-wrap:anywhere]">{value}</dd>
            </div>
          ))}
        </dl>
      ) : null}
    </div>
  )
}

function SignalledRow({ row, ecosystem, terms }: { row: Signalled; ecosystem: "npm" | "pip"; terms: TermId[] }) {
  const [open, setOpen] = useState(false)
  const evidence = row.signals.some((s) => (s.kind === "new-publisher" && (s.facts.earlier?.length ?? 0) > 0) || (s.kind === "provenance-gone" && s.facts.before))
  return (
    <li data-signal-row className="grid gap-x-6 gap-y-1 border-t border-rule px-4 py-3 sm:grid-cols-[minmax(10rem,14rem)_minmax(0,1fr)]">
      <div className="min-w-0">
        <p className="[overflow-wrap:anywhere]">
          <span data-signal-name className="font-semibold text-ink">{row.name}</span>{" "}
          <span className="font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none]">{row.version}</span>
        </p>
        <Via path={row.path} />
      </div>
      <div className="min-w-0">
        <div className="flex items-start gap-3">
          <ul className="grid min-w-0 flex-1 gap-1.5">
            {row.signals.map((signal, i) => {
              const term = KIND_TERMS[signal.kind]
              return (
                <li key={`${signal.kind} ${i}`} className="min-w-0">
                  <p className="flex flex-wrap items-center gap-x-2">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
                      <TriangleAlert aria-hidden="true" className="size-3.5 flex-none text-warn" />
                      {kindWords(signal.kind)}
                      {term && terms.includes(term) && !row.signals.slice(0, i).some((s) => KIND_TERMS[s.kind] === term) ? <Term id={term} /> : null}
                    </span>
                    <span className="text-xs text-muted [overflow-wrap:anywhere]">{`seen ${dayWords(signal.seen)} · ${sourceWords(signal.source, ecosystem)}`}</span>
                  </p>
                  <p className="text-[13px] text-ink-2 [overflow-wrap:anywhere]">{factWords(signal)}</p>
                </li>
              )
            })}
          </ul>
          {evidence ? (
            <Button type="button" variant="outline" size="sm" className="flex-none" aria-expanded={open} aria-label={`Evidence for ${row.name}`} onClick={() => setOpen((was) => !was)}>
              Evidence
              <ChevronDown aria-hidden="true" className={cn("size-3.5 transition-transform duration-200 ease-out motion-reduce:transition-none", open && "rotate-180")} />
            </Button>
          ) : null}
        </div>
        {row.notRead?.length ? <p className="mt-1 text-[13px] text-muted [overflow-wrap:anywhere]">{`Not read: ${row.notRead.join(", ")}.`}</p> : null}
        {row.reason ? (
          <div className="mt-1.5">
            <Reason text={row.reason} />
          </div>
        ) : null}
        {open ? <Evidence signals={row.signals} /> : null}
      </div>
    </li>
  )
}

/** The signed packages that carry no signal because their facts were not read. */
export const notReadOf = (signals: Signalled[] = []) => signals.filter((s) => s.signals.length === 0 && (s.notRead?.length ?? 0) > 0)

const notAvailable = (n: number) => `Signals not available for ${plural(n, "package")}`

function ShowAll({ open, total, controls, onToggle }: { open: boolean; total: number; controls: string; onToggle(): void }) {
  return (
    <div className="flex flex-wrap items-center gap-3 border-t border-rule px-4 py-2.5">
      <Button type="button" variant="outline" size="sm" aria-expanded={open} aria-controls={controls} onClick={onToggle}>
        {open ? "Show fewer" : `Show all ${plural(total, "package")}`}
      </Button>
      {open ? null : <span className="text-[13px] text-muted">{`${FIRST_SIGNALLED} of ${COUNT.format(total)}`}</span>}
    </div>
  )
}

/** The packages whose facts were not read, worded as the Review words them; headed when the block's heading names something else. */
function NotRead({ rows, headed }: { rows: Signalled[]; headed: boolean }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const listId = useId()
  const shown = open ? rows : rows.slice(0, FIRST_SIGNALLED)
  return (
    <div role={headed ? "group" : undefined} aria-labelledby={headed ? id : undefined} className="border-t border-rule">
      <div className="px-4 py-2.5">
        {headed ? (
          <h4 id={id} className="text-[13px] font-semibold text-ink">
            {notAvailable(rows.length)}
          </h4>
        ) : null}
        <ul id={listId} className={cn("grid gap-1 text-[13px]", headed && "mt-1")}>
          {shown.map((s) => (
            <li key={`${s.name}@${s.version}`} data-not-read-row className="flex flex-wrap items-baseline gap-x-1.5">
              <span className="font-medium text-ink [overflow-wrap:anywhere]">{s.name}</span>{" "}
              <span className="font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none] [overflow-wrap:anywhere]">{s.version}</span>{" "}
              <span className="text-muted [overflow-wrap:anywhere]">{`Not read: ${(s.notRead ?? []).join(", ")}.`}</span>
            </li>
          ))}
        </ul>
      </div>
      {rows.length > FIRST_SIGNALLED ? <ShowAll open={open} total={rows.length} controls={listId} onToggle={() => setOpen((was) => !was)} /> : null}
    </div>
  )
}

/**
 * The signals the review signed, in its order, which puts the worst first: each package with what pulls a hidden
 * one in, each signal with the day it was seen and its source, the raw fact and the reason. Then each pin with
 * the version the resolve would have taken, then each package whose facts were not read. Every text is the signed
 * one, rendered as text.
 */
export function SignalsCarried({ signals = [], pins = [], ecosystem }: { signals?: Signalled[]; pins?: SignedPin[]; ecosystem: "npm" | "pip" }) {
  const [open, setOpen] = useState(false)
  const listId = useId()
  const rows = signals.filter((s) => s.signals.length > 0)
  const unread = notReadOf(signals)
  const count = rows.reduce((n, s) => n + s.signals.length, 0)
  const reasons = rows.filter((s) => s.reason).length
  const shown = open ? rows : rows.slice(0, FIRST_SIGNALLED)
  // Each term opens once, at the first package that names it.
  const seen = new Set<TermId>()
  const termsOf = (row: Signalled) => {
    const own = row.signals.map((s) => KIND_TERMS[s.kind]).filter((t): t is TermId => Boolean(t) && !seen.has(t as TermId))
    for (const t of own) seen.add(t)
    return own
  }
  return (
    <Block
      tone="warn"
      icon={<TriangleAlert aria-hidden="true" className="size-4 flex-none text-warn" />}
      heading={
        rows.length > 0 ? (
          <>
            <b className="font-semibold">{plural(count, "signal")}</b>
            {` in ${plural(rows.length, "package")}, carried with ${plural(reasons, "reason")}`}
          </>
        ) : pins.length > 0 ? (
          <b className="font-semibold">{plural(pins.length, "pin")}</b>
        ) : (
          <b className="font-semibold">{notAvailable(unread.length)}</b>
        )
      }
    >
      {rows.length > 0 ? (
        <>
          <ul id={listId}>
            {shown.map((row) => (
              <SignalledRow key={`${row.name}@${row.version}`} row={row} ecosystem={ecosystem} terms={termsOf(row)} />
            ))}
          </ul>
          {rows.length > FIRST_SIGNALLED ? <ShowAll open={open} total={rows.length} controls={listId} onToggle={() => setOpen((was) => !was)} /> : null}
        </>
      ) : null}
      {pins.length > 0 ? (
        <ul>
          {pins.map((pin) => (
            <li key={`${pin.name} ${pin.to}`} data-pin-row className="grid gap-x-6 gap-y-1 border-t border-rule px-4 py-3 sm:grid-cols-[minmax(10rem,14rem)_minmax(0,1fr)]">
              <div className="min-w-0">
                <p className="font-semibold text-ink [overflow-wrap:anywhere]">{pin.name}</p>
                <Via path={pin.path} />
              </div>
              <div className="min-w-0">
                <p className="text-[13px] text-ink-2 [overflow-wrap:anywhere]">
                  <span className="sr-only">{`${pin.name} `}</span>
                  {`pinned to ${pin.to}; the resolve would have taken ${pin.from}`}
                </p>
                <Reason text={pin.reason} />
              </div>
            </li>
          ))}
        </ul>
      ) : null}
      {unread.length > 0 ? <NotRead rows={unread} headed={rows.length > 0 || pins.length > 0} /> : null}
    </Block>
  )
}

/**
 * The Signals figure: the count the review signed, or Not checked for an archive sealed before signals. A 0 is
 * checked only when every package's facts were read; otherwise the packages not read are counted below it.
 */
export function SignalsFigure({ checked, count, unread = 0 }: { checked: boolean; count: number; unread?: number }) {
  // Bounded and on its own lines, as the not-read line below, so the sentence wraps in its cell instead of wrapping the CVE counts.
  if (!checked) return <span className="block max-w-36 text-[13px] font-normal text-muted">Not checked, sealed before signals</span>
  const figure =
    count > 0 ? (
      <span className="inline-flex items-center gap-1.5 text-warn">
        <TriangleAlert aria-hidden="true" className="size-4" />
        {COUNT.format(count)}
      </span>
    ) : unread > 0 ? (
      <span className="text-ink">0</span>
    ) : (
      <span className="inline-flex items-center gap-1.5 text-ink">
        <CircleCheck aria-hidden="true" className="size-4 text-good" />0
      </span>
    )
  if (unread === 0) return figure
  return (
    <span className="grid gap-1">
      {figure}
      {/* Bounded, so the line wraps in its cell instead of widening the column and wrapping the CVE counts. */}
      <span className="max-w-36 text-[13px] font-normal text-muted">{notAvailable(unread)}</span>
    </span>
  )
}
