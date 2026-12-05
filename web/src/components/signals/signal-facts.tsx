import { ChevronDown, TriangleAlert } from "lucide-react"
import { useState, type ReactNode } from "react"

import { Term, type TermId } from "@/components/ui/term"
import { dayWords, kindWords, sourceWords, type Signal, type SignalKind } from "@/lib/signals"
import { cn } from "@/lib/utils"

const COUNT = new Intl.NumberFormat("en-US")
const plural = (n: number, one: string, many: string) => `${COUNT.format(n)} ${n === 1 ? one : many}`

/** The term each kind defines at its first appearance on a screen. */
export const KIND_TERMS: Partial<Record<SignalKind, TermId>> = { "provenance-gone": "provenance", "install-script": "install-script" }

type Facts = Signal["facts"]

function publisherFact(facts: Facts, shown: boolean): string {
  const who = shown ? "this account" : (facts.publisher ?? "this account")
  if (facts.roles?.length) {
    const recorded = facts.recorded?.length ? `the last crossing recorded ${facts.recorded.map((r) => r.user).join(", ")}` : "the last crossing recorded none"
    return `New role for ${facts.roles.map((r) => `${r.user} (${r.role})`).join(", ")}; ${recorded}.`
  }
  const runs = facts.earlier ?? []
  const versions = runs.reduce((sum, run) => sum + run.count, 0)
  const publishers = [...new Set(runs.map((run) => run.publisher))]
  if (versions === 0) return `First version by ${who}.`
  const before = versions === 1 ? "the version before came" : `the ${COUNT.format(versions)} versions before came`
  const from = publishers.length === 1 ? publishers[0] : `${COUNT.format(publishers.length)} other accounts`
  return `First version by ${who}; ${before} from ${from}.`
}

function provenanceFact(facts: Facts): string {
  const before = facts.before
  if (!facts.attested) return before ? `No attestation; ${before.version} before it carried one.` : "No attestation; the version before carried one."
  return before ? `Built from ${facts.repository ?? "another repository"}; ${before.version} from ${before.repository ?? "another repository"}.` : `Built from ${facts.repository ?? "another repository"}.`
}

function lookAlikeFact(facts: Facts): string {
  if (facts.rule) return `Same as ${facts.like ?? ""} once - . and _ are ignored.`
  const letters = facts.edits === 2 ? "Two letters" : "One letter"
  const standing = facts.rank !== undefined ? `number ${COUNT.format(facts.rank)} on the list` : facts.downloads !== undefined ? `${COUNT.format(facts.downloads)} downloads${facts.period ? ` over ${facts.period}` : ""}` : ""
  return `${letters} from ${facts.like ?? ""}${standing ? `, ${standing}` : ""}.`
}

function newPackageFact(facts: Facts): string {
  if (facts.versions === 1) return "1 version in all: the package was created with it."
  const first = facts.created ? `the first on ${dayWords(facts.created)}` : ""
  if (facts.versions === undefined) return first ? `${first[0].toUpperCase()}${first.slice(1)}.` : ""
  return `${plural(facts.versions, "version", "versions")} in all${first ? `, ${first}` : ""}.`
}

function scriptFact(facts: Facts): string {
  const article = /^[aeiou]/.test(facts.script ?? "") ? "an" : "a"
  return `Adds ${article} ${facts.script ?? "install"} script; ${facts.previous ?? "the version before"} had none.`
}

/** A signal's raw fact in one sentence; the publisher is left to its column when publisherShown. */
export function factWords(signal: Signal, publisherShown = false): string {
  const f = signal.facts
  const text = {
    "new-publisher": () => publisherFact(f, publisherShown),
    "provenance-gone": () => provenanceFact(f),
    "look-alike": () => lookAlikeFact(f),
    "new-package": () => newPackageFact(f),
    "install-script": () => scriptFact(f),
  }[signal.kind]()
  return f.notRead?.length ? `${text} Not read: ${f.notRead.join(", ")}.` : text
}

// The popular list's ecosystem shows in its facts: npm's list ranks names, PyPI's counts their downloads.
const ecosystemOf = (signal: Signal) => (signal.facts.downloads !== undefined || signal.facts.roles !== undefined ? "pip" : "npm")

const toggle = "inline-flex min-h-8 items-center gap-1 rounded-md px-1.5 font-medium text-ink [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover"

function Opener({ open, onClick, children }: { open: boolean; onClick(): void; children: ReactNode }) {
  return (
    <button type="button" aria-expanded={open} onClick={onClick} className={toggle}>
      {children}
      <ChevronDown aria-hidden="true" className={cn("size-3.5 flex-none text-muted transition-transform duration-200 ease-out motion-reduce:transition-none", open && "rotate-180")} />
    </button>
  )
}

function Attestation({ before }: { before: NonNullable<Facts["before"]> }) {
  const lines: [string, string | undefined][] = [
    ["Version", before.version],
    ["Published", before.published ? dayWords(before.published) : undefined],
    ["Built by", before.builtBy],
    ["Public log entry", before.logIndex !== undefined ? String(before.logIndex) : undefined],
    ["Repository", before.repository],
    ["Workflow", before.workflow],
    ["Ref", before.ref],
    ["Statement sha256", before.statement],
  ]
  return (
    <dl className="mt-1.5 grid grid-cols-[max-content_minmax(0,1fr)] gap-x-4 gap-y-1 border-t border-dashed border-warn-line pt-1.5 text-xs">
      {lines
        .filter(([, value]) => value)
        .map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted">{label}</dt>
            <dd className="font-mono text-ink-2 [overflow-wrap:anywhere]">{value}</dd>
          </div>
        ))}
    </dl>
  )
}

/**
 * A package's signals, one line each: its kind, the raw fact in words, and where the fact comes from. The last
 * attestation and an install script's command open in place. `terms` names the kinds' terms this list defines,
 * every one by default, so a screen defines each at its first appearance only.
 */
export function SignalFacts({ signals, publisherShown = false, terms }: { signals: Signal[]; publisherShown?: boolean; terms?: TermId[] }) {
  const [open, setOpen] = useState<Record<number, boolean>>({})
  const flip = (i: number) => setOpen((now) => ({ ...now, [i]: !now[i] }))
  return (
    <ul className="grid gap-1.5">
      {signals.map((signal, i) => {
        const term = KIND_TERMS[signal.kind]
        const before = signal.kind === "provenance-gone" ? signal.facts.before : undefined
        const command = signal.kind === "install-script" ? signal.facts.command : undefined
        return (
          <li key={`${signal.kind} ${i}`} className="grid grid-cols-[minmax(9rem,max-content)_minmax(0,1fr)_max-content] items-baseline gap-x-4 max-sm:grid-cols-1">
            <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
              <TriangleAlert aria-hidden="true" className="size-3.5 flex-none text-warn" />
              {kindWords(signal.kind)}
              {term && (terms ?? Object.values(KIND_TERMS)).includes(term) ? <Term id={term} /> : null}
            </span>
            <span className="min-w-0 text-ink-2">
              <span className="[overflow-wrap:anywhere]">{factWords(signal, publisherShown)}</span>
              {before ? (
                <>
                  {" "}
                  <Opener open={Boolean(open[i])} onClick={() => flip(i)}>
                    Last attestation
                  </Opener>
                </>
              ) : null}
              {command ? (
                <>
                  {" "}
                  <Opener open={Boolean(open[i])} onClick={() => flip(i)}>
                    Script
                  </Opener>
                </>
              ) : null}
              {before && open[i] ? <Attestation before={before} /> : null}
              {command && open[i] ? <code className="mt-1.5 block border-t border-dashed border-warn-line pt-1.5 font-mono text-xs whitespace-pre-wrap text-ink-2 [overflow-wrap:anywhere]">{command}</code> : null}
            </span>
            <span className="text-xs text-muted [overflow-wrap:anywhere] sm:text-right">{sourceWords(signal.source, ecosystemOf(signal))}</span>
          </li>
        )
      })}
    </ul>
  )
}
