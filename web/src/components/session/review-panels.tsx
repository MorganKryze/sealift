import { ArrowLeft, ArrowRight, ArrowUpRight, Check, Circle, CircleAlert, CircleX, Diamond, EyeOff, FileText, FileUp, Info, Package, PackageX, Triangle, TriangleAlert, Wrench } from "lucide-react"
import { useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react"

import type { DependencyResult, ReasonNeed } from "@/api/projects"
import type { components } from "@/api/schema"
import { Fingerprint } from "@/components/fingerprint/fingerprint"
import type { Signalled } from "@/components/session/signals-band"
import { factWords } from "@/components/signals/signal-facts"
import { Button } from "@/components/ui/button"
import { Panel } from "@/components/ui/panel"
import { Term } from "@/components/ui/term"
import { needKey } from "@/lib/addReview"
import { pinnedPlaces, pipName, pipVector, pythonNeed, withoutFix, type PipFinding, type PipPackage } from "@/lib/pipReview"
import { MAX_REASON_CHARACTERS, reasonProblem } from "@/lib/requiredReasons"
import { cveFix, cvesOf, distinctCves, type Cve, type Family } from "@/lib/reviewGroups"
import { kindWords } from "@/lib/signals"
import { cn } from "@/lib/utils"

const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const
type Severity = (typeof SEVERITIES)[number]

const SEVERITY_LOOK: Record<Severity, { icon: typeof Circle; tone: string; fill: boolean }> = {
  critical: { icon: Diamond, tone: "text-sev-critical", fill: true },
  high: { icon: Triangle, tone: "text-sev-high", fill: true },
  medium: { icon: Circle, tone: "text-sev-medium", fill: true },
  low: { icon: Circle, tone: "text-sev-low", fill: false },
  unknown: { icon: Circle, tone: "text-faint", fill: false },
}

/** A CVE's severity as Trivy prints it, upper case, read as one of the five the counts use. */
export function severityOf(cve: Cve): Severity {
  const word = cve.severity.toLowerCase()
  return (SEVERITIES as readonly string[]).includes(word) ? (word as Severity) : "unknown"
}

/** A severity's shape, word and colour, with a count in front when there is one: "▲ 3 high". */
export function SeverityMark({ severity, count, className }: { severity: Severity; count?: number; className?: string }) {
  const look = SEVERITY_LOOK[severity]
  const Icon = look.icon
  return (
    <span className={cn("inline-flex items-center gap-1 text-[13px] font-medium whitespace-nowrap", look.tone, className)}>
      <Icon aria-hidden="true" className="size-2.5 flex-none" fill={look.fill ? "currentColor" : "none"} strokeWidth={look.fill ? 1 : 2.5} />
      {count === undefined ? severity : `${count.toLocaleString("en-US")} ${severity}`}
    </span>
  )
}

/** The counts of a vector by severity, worst first, or "0" when it holds none. */
export function SeverityCounts({ vector, className }: { vector: number[]; className?: string }) {
  const entries = SEVERITIES.map((severity, index) => ({ severity, count: vector[index] ?? 0 })).filter((entry) => entry.count > 0)
  if (entries.length === 0) {
    return <span className={cn("figure text-[13px] text-muted", className)}>0</span>
  }
  return (
    <span className={cn("inline-flex flex-wrap items-center gap-x-2.5 gap-y-0.5", className)}>
      {entries.map((entry) => (
        <SeverityMark key={entry.severity} severity={entry.severity} count={entry.count} />
      ))}
    </span>
  )
}

/** The vector of a list of CVEs, critical to unknown. */
export function vectorOfCves(cves: Cve[]): number[] {
  const vector = [0, 0, 0, 0, 0]
  for (const cve of cves) vector[SEVERITIES.indexOf(severityOf(cve))] += 1
  return vector
}

/**
 * Before, an arrow, after, in mono: after's unchanged part muted, the rest bold from its first segment that
 * differs (4.17.20 to 4.17.21, 18.3.1 to 19.2.0). A long pair wraps at the arrow.
 */
export function VersionChange({ before, after, marked = true, className }: { before: string; after: string; marked?: boolean; className?: string }) {
  const from = before.split(".")
  const to = after.split(".")
  let same = 0
  while (same < to.length - 1 && to[same] === from[same]) same += 1
  const prefix = same > 0 ? `${to.slice(0, same).join(".")}.` : ""
  return (
    <span
      data-version-change={marked || undefined}
      className={cn("inline-flex min-w-0 flex-wrap items-center gap-x-1.5 font-mono text-[12.5px] [font-variant-ligatures:none]", className)}
    >
      <span className="text-muted [overflow-wrap:anywhere]">{before}</span>
      <ArrowRight aria-hidden="true" className="size-3 flex-none text-muted" />
      <span className="sr-only"> to </span>
      <span className="[overflow-wrap:anywhere]">
        {prefix ? <span className="text-muted">{prefix}</span> : null}
        <strong className="font-semibold text-ink">{after.slice(prefix.length)}</strong>
      </span>
    </span>
  )
}

/** How long ago a version was published, in the largest unit that reads: "128 days", "11 months", "5 years". */
export function releaseAge(published: string | undefined, now: Date = new Date()): string | undefined {
  if (!published) return undefined
  const days = Math.max(0, Math.round((now.getTime() - new Date(published).getTime()) / 86_400_000))
  if (Number.isNaN(days)) return undefined
  const unit = (n: number, word: string) => `${n.toLocaleString("en-US")} ${word}${n === 1 ? "" : "s"}`
  if (days < 60) return unit(days, "day")
  const months = Math.round(days / 30.4)
  if (months < 24) return unit(months, "month")
  return unit(Math.round(months / 12), "year")
}

const CVE_ID = /^CVE-\d{4}-\d{4,}$/
const GHSA_ID = /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/

/** The public advisory of a CVE or GitHub id, only for an id of either shape; no address is built from any other text. */
export function advisoryOf(id: string): string | undefined {
  if (CVE_ID.test(id)) return `https://nvd.nist.gov/vuln/detail/${id}`
  if (GHSA_ID.test(id)) return `https://github.com/advisories/${id}`
  return undefined
}

/** A CVE's id, as a link to its advisory when it has one. */
export function CveId({ id, className }: { id: string; className?: string }) {
  const advisory = advisoryOf(id)
  const look = cn("font-mono text-[12.5px] text-ink [font-variant-ligatures:none] [overflow-wrap:anywhere]", className)
  if (!advisory) return <span className={look}>{id}</span>
  return (
    <a href={advisory} target="_blank" rel="noopener noreferrer" className={cn(look, "inline-flex min-h-8 items-center underline decoration-rule-2 hover:decoration-ink")}>
      {id}
    </a>
  )
}

/** What a CVE's record says of its fix, in words. */
export function fixWords(cve: Cve): string {
  const fix = cveFix(cve)
  return fix.kind === "fixed-in" ? `fixed in ${fix.versions}` : fix.kind === "none" ? "No fixed version" : "fix not recorded"
}

/** The line a version belongs to, as a choice names it: "Keep 8", "Jump to 0.25". */
function lineOf(version: string): string {
  const match = /^(\d+)\.(\d+)/.exec(version)
  if (!match) return version
  return match[1] === "0" ? `0.${match[2]}` : match[1]
}

/**
 * Three choices or fewer, one or two words each, as radios with arrow keys. A choice with a cause is shown
 * disabled with that cause as its description, and arrow keys pass over it.
 */
function Segmented<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: { value: T; label: string; cause?: string }[]; onChange: (value: T) => void }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  const id = useId()
  const move = (event: KeyboardEvent, index: number) => {
    const step = event.key === "ArrowRight" || event.key === "ArrowDown" ? 1 : event.key === "ArrowLeft" || event.key === "ArrowUp" ? -1 : 0
    if (step === 0) return
    event.preventDefault()
    let next = index
    do next = (next + step + options.length) % options.length
    while (options[next].cause && next !== index)
    onChange(options[next].value)
    refs.current[next]?.focus()
  }
  const causes = options.flatMap((option, index) => (option.cause ? [{ index, cause: option.cause }] : []))
  return (
    <div className="flex flex-col items-start gap-2">
      <div role="radiogroup" aria-label={label} className="inline-flex rounded-lg border border-rule-2 bg-hover p-0.5">
        {options.map((option, index) => {
          const on = option.value === value
          return (
            <button
              key={option.value}
              ref={(element) => {
                refs.current[index] = element
              }}
              type="button"
              role="radio"
              aria-checked={on}
              aria-disabled={option.cause ? true : undefined}
              aria-describedby={option.cause ? `${id}-${index}` : undefined}
              tabIndex={on ? 0 : -1}
              onKeyDown={(event) => move(event, index)}
              onClick={() => {
                if (!option.cause) onChange(option.value)
              }}
              className={cn(
                "inline-flex h-9 items-center gap-1.5 rounded-md px-3.5 text-sm transition-[background-color,color] duration-150",
                on
                  ? "bg-seg-on font-semibold text-ink shadow-[0_1px_2px_rgba(var(--shadow),0.12)]"
                  : option.cause
                    ? "cursor-not-allowed text-muted"
                    : "text-ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:text-ink",
              )}
            >
              {on ? <Check aria-hidden="true" className="size-4" /> : null}
              {option.label}
            </button>
          )
        })}
      </div>
      {causes.map(({ index, cause }) => (
        <p key={index} id={`${id}-${index}`} className="text-[13px] text-muted [overflow-wrap:anywhere]">
          {cause}
        </p>
      ))}
    </div>
  )
}

/** The reason field of a panel, with its count near the limit and its problem in words. */
function ReasonField({ value, onChange, help }: { value: string; onChange: (text: string) => void; help: string }) {
  const id = useId()
  const problem = reasonProblem(value)
  const length = [...value.trim()].length
  return (
    <div className="mt-5 flex flex-col gap-1.5">
      <label htmlFor={id} className="text-[13px] font-semibold text-ink">
        Reason <span className="font-normal text-muted">required</span>
      </label>
      <textarea
        id={id}
        rows={3}
        value={value}
        spellCheck
        aria-invalid={problem !== undefined}
        aria-describedby={`${id}-help`}
        // A reason is one line: Enter adds nothing, and a pasted line break shows its problem.
        onKeyDown={(event) => {
          if (event.key === "Enter") event.preventDefault()
        }}
        onChange={(event) => onChange(event.target.value)}
        className={cn(
          "min-h-18 w-full resize-y rounded-lg border bg-bg px-3 py-2 text-sm text-ink outline-none transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ink",
          problem ? "border-bad" : "border-field",
        )}
      />
      <p id={`${id}-help`} className="text-[13px] text-muted">
        {help}
        {length >= MAX_REASON_CHARACTERS - 60 ? (
          <span className="figure ml-2 text-ink-2">{`${length} of ${MAX_REASON_CHARACTERS} characters`}</span>
        ) : null}
      </p>
    </div>
  )
}

/** Record at the left after the content, its cause above it while it waits, and what may follow it. */
function RecordAction({ cause, onRecord, children }: { cause?: string; onRecord: () => void; children?: ReactNode }) {
  const id = useId()
  return (
    <div className="mt-5 flex flex-col items-start gap-2">
      {cause ? (
        <p id={id} className="text-[13px] text-muted">
          {cause}
        </p>
      ) : null}
      <div className="flex flex-wrap items-center gap-3">
        <Button
          type="button"
          size="page"
          aria-disabled={cause ? true : undefined}
          aria-describedby={cause ? id : undefined}
          onClick={() => {
            if (!cause) onRecord()
          }}
        >
          <Check aria-hidden="true" />
          Record
        </Button>
        {children}
      </div>
    </div>
  )
}

/** Why Record waits for a reason: missing, or one the archive would refuse. */
function reasonCause(text: string): string | undefined {
  if (text.trim() === "") return "Write a reason to record."
  return reasonProblem(text)
}

function Fact({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 px-3.5 py-3", className)}>
      <p className="text-xs font-semibold text-muted">{label}</p>
      <div className="mt-0.5 text-[13px] text-ink">{children}</div>
    </div>
  )
}

const help = "Signed with the archive and read at import."

/** What a CVE's advisory says, as the analysis keeps it: plain text, never markup. */
export type Advisories = Record<string, { title?: string; published?: string }>

const PUBLISHED = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" })

function publishedOn(published: string | undefined): string | undefined {
  if (!published) return undefined
  const date = new Date(published)
  return Number.isNaN(date.getTime()) ? undefined : PUBLISHED.format(date)
}

/** What each CVE's flaw does and when its advisory was published; left out when the analysis carries none. */
function FlawFact({ cves, advisories }: { cves: { id: string; title?: string }[]; advisories?: Advisories }) {
  const flaws = cves.flatMap((cve) => {
    const advisory = advisories?.[cve.id]
    const title = advisory?.title ?? cve.title
    const date = publishedOn(advisory?.published)
    return title || date ? [{ id: cve.id, title, date }] : []
  })
  if (flaws.length === 0) return null
  return (
    <Fact label="What the flaw does" className="border-t border-rule">
      <ul className="flex flex-col gap-1.5">
        {flaws.map((flaw) => (
          <li key={flaw.id} className="flex flex-wrap items-baseline gap-x-2">
            {flaws.length > 1 ? <span className="font-mono text-xs text-muted [font-variant-ligatures:none]">{flaw.id}</span> : null}
            {flaw.title ? <span className="[overflow-wrap:anywhere]">{flaw.title}</span> : null}
            {flaw.date ? <span className="text-muted whitespace-nowrap">{flaw.date}</span> : null}
          </li>
        ))}
      </ul>
    </Fact>
  )
}

/** Each CVE with its link, its severity and its fix, under "Known CVEs" and its explanation. */
function CveList({ cves }: { cves: Cve[] }) {
  return (
    <div className="px-3.5 pt-3 pb-1">
      <p className="flex items-center gap-1 text-xs font-semibold text-muted">
        Known CVEs
        <Term id="cve" />
      </p>
      <ul className="mt-1 flex flex-col">
        {cves.map((cve) => (
          <li key={cve.id} className="flex min-h-8 flex-wrap items-center gap-x-3 border-t border-rule py-1 first:border-t-0">
            <CveId id={cve.id} />
            <SeverityMark severity={severityOf(cve)} />
            <span className="text-[13px] text-muted">{fixWords(cve)}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

interface DecidePanelProps {
  dependency: DependencyResult
  /** The version the selection holds, the current one by default. */
  version?: string
  dev: boolean
  /** What each CVE does, from the analysis, when it carries it. */
  advisories?: Advisories
  reason: string
  onRecord: (choice: { carry: true; reason: string } | { carry: false }) => void
  onClose: () => void
}

/**
 * The decision on a package that keeps a CVE no version fixes: carry it with a reason, or leave it out of
 * the archive, which asks none.
 */
export function DecidePanel({ dependency, version, dev, advisories, reason, onRecord, onClose }: DecidePanelProps) {
  const held = version ?? dependency.current
  const [choice, setChoice] = useState<"carry" | "leave">("carry")
  const [text, setText] = useState(reason)
  const cves = distinctCves(cvesOf(dependency, held)).filter((cve) => cveFix(cve).kind !== "fixed-in")
  const newest = newestOf(dependency)
  const cause = choice === "carry" ? reasonCause(text) : undefined

  return (
    <Panel open onClose={onClose} tone="warn" heading="Decision" icon={CircleAlert}>
      <p className="flex flex-wrap items-baseline gap-x-2 text-[22px] font-semibold tracking-tight text-ink">
        <span className="[overflow-wrap:anywhere]">{dependency.name}</span>
        <span className="font-mono text-base font-normal text-muted [font-variant-ligatures:none] [overflow-wrap:anywhere]">{held}</span>
      </p>
      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        <SeverityCounts vector={vectorOfCves(cves)} />
        {dev ? (
          <span className="inline-flex h-7 items-center gap-1.5 rounded-full border border-rule-2 px-2.5 text-[13px] text-ink-2">
            <Wrench aria-hidden="true" className="size-3.5" />
            Dev dependency
          </span>
        ) : null}
      </div>

      <div className="mt-4 rounded-xl border border-rule">
        <CveList cves={cves} />
        <FlawFact cves={cves} advisories={advisories} />
        <Fact label="Newest version" className="border-t border-rule">
          <span className="font-mono [font-variant-ligatures:none] [overflow-wrap:anywhere]">{newest}</span>
          {newest === held ? <span>, this one</span> : null}
        </Fact>
      </div>

      <div className="mt-5">
        <Segmented
          label={`What to do with ${dependency.name}`}
          value={choice}
          onChange={setChoice}
          options={[
            { value: "carry", label: "Carry" },
            { value: "leave", label: "Leave out" },
          ]}
        />
      </div>
      {choice === "carry" ? (
        <ReasonField value={text} onChange={setText} help={help} />
      ) : (
        <p className="mt-4 text-[13px] text-ink-2">{`The archive will not carry ${dependency.name}.`}</p>
      )}
      <RecordAction cause={cause} onRecord={() => onRecord(choice === "carry" ? { carry: true, reason: text.trim() } : { carry: false })} />
    </Panel>
  )
}

interface AddDecidePanelProps {
  name: string
  version: string
  /** The added package that brings it, for a hidden dependency. */
  via?: string
  /** The CVEs no version fixes, empty for a peer conflict. */
  cves: Cve[]
  advisories?: Advisories
  /** The newest version on the registry as the analysis read it, when it did. */
  newest?: string
  publisher: { state: "named" | "no-attestation" | "not-available"; name?: string }
  peer?: { peer: string; range: string; projectVersion: string }
  /** What else asks the reason, such as a major jump or a yanked release. */
  fact?: string
  /** A dependency the registry lacks: the fact is all the panel knows, so it shows no release facts. */
  missing?: boolean
  /** The package Leave out takes out of the add, with what only it brings; absent where nothing can leave. */
  leaves?: string
  reason: string
  onRecord: (choice: { carry: true; reason: string } | { carry: false }) => void
  onClose: () => void
}

/**
 * The decision on what an add brings: a CVE no version fixes, or a peer range that excludes the project's
 * version. Carry it with a reason, or leave the package that brings it out of the add.
 */
export function AddDecidePanel({ name, version, via, cves, advisories, newest, publisher, peer, fact, missing, leaves, reason, onRecord, onClose }: AddDecidePanelProps) {
  const [choice, setChoice] = useState<"carry" | "leave">("carry")
  const [text, setText] = useState(reason)
  const cause = choice === "carry" ? reasonCause(text) : undefined
  const who = publisher.state === "named" ? (publisher.name ?? "Not available") : publisher.state === "no-attestation" ? "No attestation" : "Not available"

  return (
    <Panel open onClose={onClose} tone="warn" heading="Decision" icon={CircleAlert}>
      <p className="flex flex-wrap items-baseline gap-x-2 text-[22px] font-semibold tracking-tight text-ink">
        <span className="[overflow-wrap:anywhere]">{name}</span>
        <span className="font-mono text-base font-normal text-muted [font-variant-ligatures:none] [overflow-wrap:anywhere]">{version}</span>
      </p>
      {via ? <p className="mt-1 text-[13px] text-muted [overflow-wrap:anywhere]">{`via ${via}`}</p> : null}
      {cves.length > 0 ? (
        <div className="mt-2.5">
          <SeverityCounts vector={vectorOfCves(cves)} />
        </div>
      ) : null}

      <div className="mt-4 rounded-xl border border-rule">
        {cves.length > 0 ? <CveList cves={cves} /> : null}
        <FlawFact cves={cves} advisories={advisories} />
        {peer ? (
          <Fact label="Peer dependency" className={cn(cves.length > 0 && "border-t border-rule")}>
            <span className="[overflow-wrap:anywhere]">{`${peer.peer} `}</span>
            <span className="font-mono [font-variant-ligatures:none] [overflow-wrap:anywhere]">{peer.range}</span>
            <span className="text-muted">{`, the project has ${peer.peer} `}</span>
            <span className="font-mono [font-variant-ligatures:none] [overflow-wrap:anywhere]">{peer.projectVersion}</span>
          </Fact>
        ) : null}
        {fact ? (
          <Fact label={missing ? "Not in this archive" : "Release"} className={cn((cves.length > 0 || peer) && "border-t border-rule")}>
            <span className="[overflow-wrap:anywhere]">{fact}</span>
          </Fact>
        ) : null}
        {missing ? null : (
        <>
        <Fact label="Newest version" className="border-t border-rule">
          {newest ? (
            <>
              <span className="font-mono [font-variant-ligatures:none] [overflow-wrap:anywhere]">{newest}</span>
              {newest === version ? <span>, this one</span> : null}
            </>
          ) : (
            "Not available"
          )}
        </Fact>
        <Fact label="Publisher" className="border-t border-rule">
          <span className="[overflow-wrap:anywhere]">{who}</span>
        </Fact>
        </>
        )}
      </div>

      <div className="mt-5">
        {leaves ? (
          <Segmented
            label={`What to do with ${name}`}
            value={choice}
            onChange={setChoice}
            options={[
              { value: "carry", label: "Carry" },
              { value: "leave", label: "Leave out" },
            ]}
          />
        ) : null}
      </div>
      {choice === "carry" ? (
        <ReasonField value={text} onChange={setText} help={help} />
      ) : (
        <p className="mt-4 text-[13px] text-ink-2">{leaves === name ? `The add will not carry ${name} or what only it brings.` : `The add will not carry ${leaves}, ${name} or what only ${leaves} brings.`}</p>
      )}
      <RecordAction cause={cause} onRecord={() => onRecord(choice === "carry" ? { carry: true, reason: text.trim() } : { carry: false })} />
    </Panel>
  )
}

export type PinOffer = components["schemas"]["PinOffer"]

const MONTH = new Intl.DateTimeFormat("en-US", { month: "short", year: "numeric", timeZone: "UTC" })
const plural = (n: number, one: string, many: string) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`
const mono = "font-mono text-[12.5px] [font-variant-ligatures:none] [overflow-wrap:anywhere]"

/** The package a signal need names, for a need of one package; undefined for a group, which Decide covers as one. */
export function signalledOf(key: string, needs: ReasonNeed[], signalled: Signalled[]): Signalled | undefined {
  const need = needs.find((n) => n.kind === "signal" && needKey(n) === key)
  if (!need || need.group || need.dependencies.length !== 1) return undefined
  return signalled.find((s) => `${s.name}@${s.version}` === need.dependencies[0])
}

/** The evidence of a signalled package: its publisher and the earlier ones, its provenance and last attestation, its other facts. */
function SignalEvidence({ item, cves }: { item: Signalled; cves?: Cve[] }) {
  const publisher = item.signals.find((s) => s.kind === "new-publisher")
  const provenance = item.signals.find((s) => s.kind === "provenance-gone")
  const others = item.signals.filter((s) => s.kind !== "new-publisher" && s.kind !== "provenance-gone")
  const runs = [...(publisher?.facts.earlier ?? [])].reverse()
  const before = provenance?.facts.before
  const cell = "border-t border-rule first:border-t-0"
  return (
    <div className="mt-4 rounded-xl border border-rule">
      {publisher ? (
        <Fact label={`Publisher of ${item.version}`} className={cell}>
          {publisher.facts.roles?.length ? (
            <span className="[overflow-wrap:anywhere]">{factWords(publisher)}</span>
          ) : (
            <>
              <span className={mono}>{publisher.facts.publisher ?? "Not available"}</span>
              <span>, first version by this account</span>
            </>
          )}
        </Fact>
      ) : null}
      {runs.length > 0 ? (
        <Fact label={new Set(runs.map((run) => run.publisher)).size === 1 ? "Earlier publisher" : "Earlier publishers"} className={cell}>
          <ul className="flex flex-col gap-0.5">
            {runs.map((run, i) => (
              <li key={`${run.from} ${i}`}>
                <span className={mono}>{run.publisher}</span>
                {`, ${run.count > 1 ? `${run.from} to ${run.to}` : run.from}${run.firstDate ? `, since ${MONTH.format(new Date(run.firstDate))}` : ""}`}
              </li>
            ))}
          </ul>
        </Fact>
      ) : null}
      {provenance ? (
        <Fact label="Provenance" className={cell}>
          {provenance.facts.attested ? `Built from ${provenance.facts.repository ?? "another repository"}` : `None on ${item.version}`}
        </Fact>
      ) : null}
      {others.map((signal) => (
        <Fact key={signal.kind} label={kindWords(signal.kind)} className={cell}>
          <span className="[overflow-wrap:anywhere]">{factWords(signal)}</span>
        </Fact>
      ))}
      {cves ? (
        <Fact label={`Known CVEs on ${item.version}`} className={cell}>
          <SeverityCounts vector={vectorOfCves(cves)} />
        </Fact>
      ) : null}
      {!item.direct && item.path?.length ? (
        <Fact label="Pulled in by" className={cell}>
          <span className={mono}>{item.path.join(" › ")}</span>
        </Fact>
      ) : null}
      {item.notRead?.length ? (
        <Fact label="Not read" className={cell}>
          <span className="[overflow-wrap:anywhere]">{item.notRead.join(", ")}</span>
        </Fact>
      ) : null}
      {before ? (
        <Fact label={`Attestation of ${before.version}`} className={cell}>
          {before.repository ? <p className="[overflow-wrap:anywhere]">{[before.repository, before.workflow].filter(Boolean).join(", ")}</p> : null}
          {before.statement ? (
            <div className="mt-1.5">
              <Fingerprint value={before.statement} label="Statement sha256" />
            </div>
          ) : null}
        </Fact>
      ) : null}
    </div>
  )
}

/** What Pin holds and what the held version's CVEs leave open above it. */
function PinWords({ name, offer }: { name: string; offer: PinOffer }) {
  const version = offer.version ?? ""
  const ids = offer.cves ?? []
  return (
    <div className="mt-3 flex flex-col gap-2 text-[13px] text-ink-2">
      <p className="[overflow-wrap:anywhere]">
        <span className={mono}>{version}</span>
        {` is the newest version by an earlier publisher that every range asking for ${name} accepts. Record queues a new analysis that holds it there.`}
      </p>
      <div>
        <p className="text-xs font-semibold text-muted">{offer.held ? `Known CVEs of ${offer.held} fixed above ${version}` : "Known CVEs"}</p>
        {!offer.held ? (
          <p>Known once analysed</p>
        ) : ids.length === 0 ? (
          <p className="figure">0</p>
        ) : (
          <ul className="flex flex-wrap gap-x-3">
            {ids.map((id) => (
              <li key={id}>
                <CveId id={id} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}

interface SignalDecidePanelProps {
  item: Signalled
  /** The version the project holds, which Keep keeps; a direct dependency of an update only. */
  held?: string
  /** What Pin offers, for a hidden dependency of an update. */
  offer?: PinOffer
  flow: "update" | "add" | "pip"
  /** The version's known CVEs, when the analysis lists them. */
  cves?: Cve[]
  reason: string
  /** Back to Check, for an add's package. */
  onBack?: () => void
  /** True while a recorded choice waits on the server. */
  busy?: boolean
  /** What the server answered a recorded choice it refused. */
  notice?: ReactNode
  onRecord: (choice: "carry" | "keep" | "pin", reason: string) => void
  onClose: () => void
}

/**
 * The decision on a signalled package, with its evidence. One reason covers all its signals. An update offers
 * Carry or Keep on a direct dependency and Carry or Pin on a hidden one; an add offers Carry or Back to Check;
 * pip offers Carry.
 */
export function SignalDecidePanel({ item, held, offer, flow, cves, reason, onBack, busy, notice, onRecord, onClose }: SignalDecidePanelProps) {
  const [choice, setChoice] = useState<"carry" | "keep" | "pin">("carry")
  const [text, setText] = useState(reason)
  const options: { value: "carry" | "keep" | "pin"; label: string; cause?: string }[] = [{ value: "carry", label: `Carry ${item.version}` }]
  if (flow === "update" && item.direct && held && held !== item.version) options.push({ value: "keep", label: `Keep ${held}` })
  if (flow === "update" && !item.direct) {
    options.push(offer?.version ? { value: "pin", label: `Pin ${offer.version}` } : { value: "pin", label: "Pin", cause: offer?.cause ?? "No version to pin: analyse again." })
  }
  const cause = busy ? "Queueing the analysis." : choice === "keep" ? undefined : reasonCause(text)
  const count = item.signals.length

  return (
    <Panel open onClose={onClose} tone="warn" heading="Decision" icon={CircleAlert}>
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <p className="text-[22px] font-semibold tracking-tight text-ink [overflow-wrap:anywhere]">{item.name}</p>
        {held && held !== item.version ? (
          <VersionChange before={held} after={item.version} marked={false} className="text-[15px]" />
        ) : (
          <span className="font-mono text-base text-muted [font-variant-ligatures:none] [overflow-wrap:anywhere]">{item.version}</span>
        )}
      </div>
      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        <span className="inline-flex h-7 items-center gap-1.5 rounded-full border border-warn-line bg-warn-tint px-2.5 text-[13px] font-semibold text-warn">
          <TriangleAlert aria-hidden="true" className="size-3.5" />
          {plural(count, "signal", "signals")}
        </span>
        <span className="inline-flex h-7 items-center gap-1.5 rounded-full border border-rule-2 px-2.5 text-[13px] text-ink-2">
          {item.direct ? <Package aria-hidden="true" className="size-3.5" /> : <EyeOff aria-hidden="true" className="size-3.5" />}
          {item.direct ? "Direct dependency" : "Hidden dependency"}
        </span>
      </div>

      <SignalEvidence item={item} cves={cves} />

      {options.length > 1 ? (
        <div className="mt-5">
          <Segmented label={`What to do with ${item.name}`} value={choice} onChange={setChoice} options={options} />
        </div>
      ) : null}
      {choice === "pin" && offer?.version ? <PinWords name={item.name} offer={offer} /> : null}
      {choice === "keep" ? (
        <p className="mt-4 text-[13px] text-ink-2">{`The archive keeps ${item.name} ${held}.`}</p>
      ) : (
        <ReasonField value={text} onChange={setText} help={help} />
      )}
      <RecordAction cause={cause} onRecord={() => onRecord(choice, choice === "keep" ? "" : text.trim())}>
        {flow === "add" && onBack ? (
          <Button type="button" variant="outline" size="page" onClick={onBack}>
            <ArrowLeft aria-hidden="true" />
            Back to Check
          </Button>
        ) : null}
      </RecordAction>
      {notice ? <div className="mt-3">{notice}</div> : null}
    </Panel>
  )
}

/** The highest version the analysis lists for a dependency, its current one when it lists none higher. */
function newestOf(dependency: DependencyResult): string {
  const parts = (version: string) => {
    const [core, pre] = version.split(/-(.*)/s, 2)
    return { numbers: core.split(".").map((n) => Number.parseInt(n, 10) || 0), pre: pre ?? "" }
  }
  const higher = (a: string, b: string) => {
    const x = parts(a)
    const y = parts(b)
    for (let i = 0; i < Math.max(x.numbers.length, y.numbers.length); i++) {
      const d = (x.numbers[i] ?? 0) - (y.numbers[i] ?? 0)
      if (d !== 0) return d > 0
    }
    // A release ranks above its own pre-releases.
    if (x.pre === "" || y.pre === "") return x.pre === "" && y.pre !== ""
    return x.pre.localeCompare(y.pre, "en", { numeric: true }) > 0
  }
  return dependency.candidates.reduce((best, candidate) => (higher(candidate.version, best) ? candidate.version : best), dependency.current)
}

interface JumpPanelProps {
  dependency: DependencyResult
  family?: Family
  /** The family's dependencies, the one pressed among them; the dependency alone when there is no family. */
  members?: DependencyResult[]
  reason: string
  onRecord: (choice: { jump: true; reason: string } | { jump: false }) => void
  onClose: () => void
}

/** A major jump the analysis recorded: keep the current line, or take the next major with a reason. A family moves as one. */
export function JumpPanel({ dependency, family, members, reason, onRecord, onClose }: JumpPanelProps) {
  const [choice, setChoice] = useState<"keep" | "jump">("jump")
  const [text, setText] = useState(reason)
  const moving = (members && members.length > 0 ? members : [dependency]).filter((d) => d.jump)
  const jumpOf = (d: DependencyResult) => d.candidates.find((c) => c.version === d.jump)
  const sum = (vectors: number[][]) => vectors.reduce((t, v) => t.map((n, i) => n + (v[i] ?? 0)), [0, 0, 0, 0, 0])
  const now = sum(moving.map((d) => d.vector))
  const after = sum(moving.map((d) => jumpOf(d)?.vector ?? d.vector))
  const total = (v: number[]) => v.reduce((a, b) => a + b, 0)
  // A publisher change is the one signal a jump shows as a fact; the jump itself is the panel.
  const signals = moving.flatMap((d) => (jumpOf(d)?.signals ?? []).filter((s) => s.name === "publisher-changed").map((s) => ({ name: d.name, signal: s })))
  const cause = choice === "jump" ? reasonCause(text) : undefined
  const age = releaseAge(jumpOf(dependency)?.published)

  return (
    <Panel open onClose={onClose} tone="info" heading="Major jump" icon={ArrowUpRight}>
      {family ? (
        <div data-version-change className="flex flex-wrap items-center gap-x-2">
          <p className="text-[22px] font-semibold tracking-tight text-ink [overflow-wrap:anywhere]">{family.name}</p>
          <span className="text-[15px] text-muted">{`${moving.length} packages that move together`}</span>
          <Term id="major-jump" />
        </div>
      ) : (
        <div data-version-change className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <p className="text-[22px] font-semibold tracking-tight text-ink [overflow-wrap:anywhere]">{dependency.name}</p>
          <VersionChange before={dependency.current} after={dependency.jump ?? dependency.current} marked={false} className="text-[15px]" />
          <Term id="major-jump" />
        </div>
      )}

      {family ? (
        <div className="mt-4 rounded-xl border border-rule px-3.5 py-1">
          <table className="w-full text-[13px]">
            <thead>
              <tr className="text-left text-xs text-muted">
                <th scope="col" className="py-2 font-semibold">Package</th>
                <th scope="col" className="py-2 font-semibold">Kept to next major</th>
                <th scope="col" className="py-2 text-right font-semibold">Age</th>
              </tr>
            </thead>
            <tbody>
              {moving.map((d) => (
                <tr key={d.name} className="border-t border-rule">
                  <td className="py-2 pr-3 font-medium text-ink [overflow-wrap:anywhere]">{d.name}</td>
                  <td className="py-2 pr-3">
                    <VersionChange before={d.current} after={d.jump ?? d.current} />
                  </td>
                  <td className="py-2 text-right whitespace-nowrap text-ink-2">{releaseAge(jumpOf(d)?.published) ?? "no date"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      <div className="mt-4 grid grid-cols-1 rounded-xl border border-rule sm:grid-cols-2">
        {family ? null : <Fact label="Release age">{age ? <span className="figure">{age}</span> : "no date"}</Fact>}
        <Fact label="Known CVEs" className={family ? "sm:col-span-2" : "border-rule max-sm:border-t sm:border-l"}>
          <span className="inline-flex flex-wrap items-center gap-x-1.5">
            {total(now) === 0 ? <span className="figure">0</span> : <SeverityCounts vector={now} />}
            <ArrowRight aria-hidden="true" className="size-3 text-muted" />
            <span className="sr-only"> to </span>
            {total(after) === 0 ? <span className="figure">0</span> : <SeverityCounts vector={after} />}
          </span>
        </Fact>
        {signals.map(({ name, signal }) => (
          <Fact key={`${name}:${signal.name}`} label={family ? name : "Signal"} className="border-t border-rule sm:col-span-2">
            <span className="inline-flex items-start gap-1.5">
              <Info aria-hidden="true" className="mt-0.5 size-3.5 flex-none text-muted" />
              <span className="[overflow-wrap:anywhere]">{signal.evidence}</span>
            </span>
          </Fact>
        ))}
      </div>

      <div className="mt-5">
        <Segmented
          label={`What to do with ${family?.name ?? dependency.name}`}
          value={choice}
          onChange={setChoice}
          options={[
            { value: "keep", label: `Keep ${lineOf(dependency.current)}` },
            { value: "jump", label: `Jump to ${lineOf(dependency.jump ?? dependency.current)}` },
          ]}
        />
      </div>
      {choice === "jump" ? <ReasonField value={text} onChange={setText} help={help} /> : null}
      <RecordAction cause={cause} onRecord={() => onRecord(choice === "jump" ? { jump: true, reason: text.trim() } : { jump: false })} />
    </Panel>
  )
}


/** A pip finding read as the npm CVE shape, its fixing versions as the record lists them. */
export function pipCve(finding: PipFinding): Cve {
  return { id: finding.id, severity: finding.severity, fixedIn: finding.fixedVersions.join(", ") }
}

/** Where a package is pinned, each file and line, or "dependency" for a package no file pins. */
export function PinnedIn({ pkg, className, stacked = false }: { pkg: { pinnedAt?: PipPackage["pinnedAt"]; files?: string[] }; className?: string; stacked?: boolean }) {
  const places = pinnedPlaces(pkg)
  if (places.length === 0) return <span className={cn("text-muted", className)}>dependency</span>
  // A narrow table column: each file keeps one line, its line number muted below it.
  if (stacked && pkg.pinnedAt && pkg.pinnedAt.length > 0) {
    return (
      <span className={cn("flex flex-col font-mono text-[12.5px] [font-variant-ligatures:none]", className)}>
        {pkg.pinnedAt.map((place) => (
          <span key={`${place.file}:${place.line}`} className="flex flex-col">
            <span className="whitespace-nowrap">{place.file}</span>
            <span className="text-xs text-muted">line {place.line.toLocaleString("en-US")}</span>
          </span>
        ))}
      </span>
    )
  }
  return (
    <span className={cn("flex flex-col font-mono text-[12.5px] [font-variant-ligatures:none]", className)}>
      {places.map((place) => (
        <span key={place} className="[overflow-wrap:anywhere]">
          {place}
        </span>
      ))}
    </span>
  )
}

/** The page's way out of a decision the files make: a new crossing of the project. */
function ReplaceFiles({ onReplace }: { onReplace: () => void }) {
  return (
    <Button type="button" variant="outline" size="page" onClick={onReplace}>
      <FileUp aria-hidden="true" />
      Replace files
    </Button>
  )
}

/** The panel's facts every pip decision shares: where it is pinned and its wheel. */
function PipPlaceFacts({ pkg }: { pkg: PipPackage }) {
  return (
    <>
      <Fact label="Pinned in" className="border-t border-rule first:border-t-0">
        <PinnedIn pkg={pkg} />
      </Fact>
      <Fact label="Wheel" className="border-t border-rule">
        {pkg.wheel ? <span className="font-mono text-[12.5px] [font-variant-ligatures:none] [overflow-wrap:anywhere]">{pkg.wheel.file}</span> : <span className="text-muted">none for the target</span>}
      </Fact>
    </>
  )
}

type PipTarget = components["schemas"]["PipTarget"]
type NoWheelFix = NonNullable<PipFinding["noWheelFix"]>

/** What the index publishes for a fixing release the target cannot install. */
const PUBLISHES: Record<NoWheelFix["publishes"], string> = {
  "source-only": "its source only",
  "other-platforms": "wheels for other platforms only",
  "requires-python": "wheels for another Python only",
  "no-files": "no file",
}

interface PipDecidePanelProps {
  pkg: PipPackage
  kind: "cve-without-fix" | "yanked"
  advisories?: Advisories
  /** The deployment's target, said beside a fix that publishes nothing it installs. */
  target?: PipTarget
  reason: string
  onRecord: (reason: string) => void
  onReplace: () => void
  onClose: () => void
  /** Moves the target to the Python a fix needs and analyses again, offered when Requires-Python alone holds every fix back. */
  raise?: { pending: boolean; error?: string; onRaise: (python: string) => void }
}

/** The higher of two Python versions written 3.x.y. */
function higherPython(a: string, b: string): string {
  const pa = a.split(".").map(Number)
  const pb = b.split(".").map(Number)
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return (pa[i] ?? 0) > (pb[i] ?? 0) ? a : b
  return a
}

/**
 * A pip package that keeps a CVE no version fixes, or whose release the index yanked: a reason, or new
 * files. A pip export carries the whole set, so there is no Carry or Leave out.
 */
export function PipDecidePanel({ pkg, kind, advisories, target, reason, onRecord, onReplace, onClose, raise }: PipDecidePanelProps) {
  const [text, setText] = useState(reason)
  const cves = pkg.cves.filter(withoutFix).map(pipCve)
  const fixes = kind === "cve-without-fix" ? [...new Map(pkg.cves.flatMap((cve) => (cve.noWheelFix ? [[cve.noWheelFix.version, cve.noWheelFix] as const] : []))).values()] : []
  const cause = reasonCause(text)
  const indexReason = pkg.yanked?.reason.trim() ?? ""
  // Every fix held back by one Requires-Python says which Python it needs.
  const specs = new Set(fixes.map((fix) => (fix.publishes === "requires-python" ? fix.requiresPython : undefined)))
  const needed = specs.size === 1 ? [...specs][0] : undefined
  const python = fixes.length > 0 && fixes.every((fix) => fix.lowestPython) ? fixes.map((fix) => fix.lowestPython!).reduce(higherPython) : undefined

  return (
    <Panel open onClose={onClose} tone="warn" heading="Decision" icon={CircleAlert}>
      <p className="flex flex-wrap items-baseline gap-x-2 text-[22px] font-semibold tracking-tight text-ink">
        <span className="[overflow-wrap:anywhere]">{pipName(pkg)}</span>
        <span className="font-mono text-base font-normal text-muted [font-variant-ligatures:none] [overflow-wrap:anywhere]">{pkg.version}</span>
      </p>
      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        {kind === "yanked" ? (
          <span className="inline-flex items-center gap-1">
            <span className="inline-flex h-7 items-center gap-1.5 rounded-full border border-warn-line bg-warn-tint px-2.5 text-[13px] font-semibold text-warn">
              <PackageX aria-hidden="true" className="size-3.5" />
              Yanked
            </span>
            <Term id="yanked" />
          </span>
        ) : (
          <SeverityCounts vector={pipVector(pkg.cves.filter(withoutFix))} />
        )}
        {fixes.length > 0 ? (
          <span className="inline-flex h-7 items-center gap-1.5 rounded-full border border-bad-line bg-bad-tint px-2.5 text-[13px] font-semibold text-bad">
            <CircleX aria-hidden="true" className="size-3.5" />
            {needed ? `Fix needs Python ${needed}` : "Fix has no wheel for the target"}
          </span>
        ) : null}
        <span className="inline-flex min-h-7 items-center gap-1.5 rounded-full border border-rule-2 px-2.5 text-[13px] text-ink-2">
          <FileText aria-hidden="true" className="size-3.5 flex-none" />
          <PinnedIn pkg={pkg} className="font-sans" />
        </span>
      </div>

      <div className="mt-4 rounded-xl border border-rule">
        {kind === "yanked" ? (
          <Fact label="Index reason">{indexReason ? <span className="[overflow-wrap:anywhere]">{`“${indexReason}”`}</span> : <span className="text-muted">No reason given</span>}</Fact>
        ) : (
          <>
            <CveList cves={cves} />
            <FlawFact cves={pkg.cves.filter(withoutFix)} advisories={advisories} />
            {fixes.map((fix) => (
              <Fact key={fix.version} label="Fixed in" className="border-t border-rule">
                <span>{`${fix.version} and later; ${fix.publishes === "requires-python" ? `the fix needs ${pythonNeed(fix.requiresPython, target?.python)}` : `the index publishes ${PUBLISHES[fix.publishes]}`}${fix.files?.length ? ":" : "."}`}</span>
                {(fix.files ?? []).map((file) => (
                  <span key={file} className="mt-1 block font-mono text-[12.5px] text-ink-2 [font-variant-ligatures:none] [overflow-wrap:anywhere]">
                    {file}
                  </span>
                ))}
              </Fact>
            ))}
            {fixes.length > 0 && target ? (
              <Fact label="Target" className="border-t border-rule">
                Python <span className="figure font-semibold">{target.python}</span> · {target.os} {target.cpu} · glibc <span className="figure font-semibold">{target.glibc}</span>
              </Fact>
            ) : null}
          </>
        )}
        <Fact label="Wheel" className="border-t border-rule">
          {pkg.wheel ? <span className="font-mono text-[12.5px] [font-variant-ligatures:none] [overflow-wrap:anywhere]">{pkg.wheel.file}</span> : <span className="text-muted">none for the target</span>}
        </Fact>
      </div>

      <ReasonField value={text} onChange={setText} help={help} />
      <RecordAction cause={cause} onRecord={() => onRecord(text.trim())}>
        <ReplaceFiles onReplace={onReplace} />
        {python && raise ? (
          <Button type="button" variant="outline" size="page" disabled={raise.pending} onClick={() => raise.onRaise(python)}>
            <Wrench aria-hidden="true" />
            {`Use Python ${python} and analyse again`}
          </Button>
        ) : null}
      </RecordAction>
      {python && raise ? (
        <>
          <p className="mt-2 text-[13px] text-muted">{`The runtime that installs these packages must run Python ${python} too.`}</p>
          {raise.error ? (
            <p role="alert" className="mt-2 text-[13px] text-bad [overflow-wrap:anywhere]">
              {raise.error}
            </p>
          ) : null}
        </>
      ) : null}
    </Panel>
  )
}

/** A ranked pin's jump out of its major: the version it keeps, the one it would take, and their known CVEs. */
export type PinJump = { keep: string; to: string; age?: string; before: number[]; after: number[]; onKeep: () => void }

interface PipJumpPanelProps {
  pkg: PipPackage
  reason: string
  /** For a ranked pin, Keep or Jump to its jump; absent for a pin the files moved out of its major. */
  choice?: PinJump
  onRecord: (reason: string) => void
  onReplace: () => void
  onClose: () => void
}

/**
 * A pin out of its major: a reason, or new files when the files moved it since the previous crossing; Keep
 * or Jump to, with a reason for the jump, when the ranking found it.
 */
export function PipJumpPanel({ pkg, reason, choice, onRecord, onReplace, onClose }: PipJumpPanelProps) {
  const [text, setText] = useState(reason)
  const [move, setMove] = useState<"keep" | "jump">("jump")
  const before = choice?.before ?? pipVector(pkg.previous?.cves ?? [])
  const after = choice?.after ?? pipVector(pkg.cves)
  const sum = (v: number[]) => v.reduce((a, b) => a + b, 0)
  const age = choice ? choice.age : releaseAge(pkg.wheel?.uploadedAt)
  const jumping = !choice || move === "jump"
  const cause = jumping ? reasonCause(text) : undefined

  return (
    <Panel open onClose={onClose} tone="info" heading="Major jump" icon={ArrowUpRight}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <p className="text-[22px] font-semibold tracking-tight text-ink [overflow-wrap:anywhere]">{pipName(pkg)}</p>
        <VersionChange before={choice?.keep ?? pkg.previous?.version ?? pkg.version} after={choice?.to ?? pkg.version} className="text-[15px]" />
        <Term id="major-jump" />
      </div>

      <div className="mt-4 grid grid-cols-1 rounded-xl border border-rule sm:grid-cols-2">
        <Fact label="Release age">{age ? <span className="figure">{age}</span> : "no date"}</Fact>
        <Fact label="Known CVEs" className="border-rule max-sm:border-t sm:border-l">
          <span className="inline-flex flex-wrap items-center gap-x-1.5">
            {sum(before) === 0 ? <span className="figure">0</span> : <SeverityCounts vector={before} />}
            <ArrowRight aria-hidden="true" className="size-3 text-muted" />
            <span className="sr-only"> to </span>
            {sum(after) === 0 ? <span className="figure">0</span> : <SeverityCounts vector={after} />}
          </span>
        </Fact>
        <div className="border-t border-rule sm:col-span-2">
          {choice ? (
            <Fact label="Pinned in">
              <PinnedIn pkg={pkg} />
            </Fact>
          ) : (
            <PipPlaceFacts pkg={pkg} />
          )}
        </div>
      </div>

      {choice ? (
        <div className="mt-5">
          <Segmented
            label={`What to do with ${pipName(pkg)}`}
            value={move}
            onChange={setMove}
            options={[
              { value: "keep", label: `Keep ${choice.keep}` },
              { value: "jump", label: `Jump to ${choice.to}` },
            ]}
          />
        </div>
      ) : null}
      {jumping ? <ReasonField value={text} onChange={setText} help={help} /> : null}
      <RecordAction cause={cause} onRecord={() => (jumping ? onRecord(text.trim()) : choice?.onKeep())}>
        {choice ? null : <ReplaceFiles onReplace={onReplace} />}
      </RecordAction>
    </Panel>
  )
}
