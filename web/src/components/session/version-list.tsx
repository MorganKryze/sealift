import { ArrowUpRight, ChevronsDown, ChevronsUp, PackageX, Sparkle, UserRound } from "lucide-react"
import { useId, useState } from "react"

import { SeverityCounts } from "@/components/session/review-panels"
import { Button } from "@/components/ui/button"
import type { Counts } from "@/lib/pipReview"
import { cn } from "@/lib/utils"

/** One version of a pin as its list shows it: the pinned one, a newer one of its line, or its jump. */
export type VersionOption = {
  version: string
  label?: "Current" | "Proposed"
  /** The block's badge: Yanked, No wheel for the target, Too recent or Does not resolve, or npm's blocking signal in words. */
  blocked?: string
  analysed: boolean
  counts?: Counts
  /** The CVE ids its scan found, each once, the most severe first. */
  cves?: string[]
  age?: string
  /** Shown before Show all: the pinned version, a key version, the latest of the line, the proposed one. */
  key: boolean
}

const GRID = "grid grid-cols-[2.25rem_minmax(5.5rem,9rem)_minmax(0,1fr)_5.5rem_7.5rem] items-center"
const mono = "font-mono text-[12.5px] [font-variant-ligatures:none] [overflow-wrap:anywhere]"
const BAR_TONE = ["bg-sev-critical", "bg-sev-high", "bg-sev-medium", "bg-sev-low", "bg-faint"]
const LINE = /^\s*v?(?:\d+!)?(\d+)/

const SEVERITY_WORDS = ["critical", "high", "medium", "low", "unknown"]

// The Known CVEs column holds 34 monospace characters of ids and "+N" on one line at the Review's width: two CVE
// ids, or a GHSA id and a CVE id.
const IDS_WIDTH = 34

/** The first CVE ids that fit a row's line, at least one. */
function shownIds(ids: string[]): string[] {
  const shown: string[] = []
  let width = -1
  for (const id of ids) {
    width += id.length + 1
    if (shown.length > 0 && width > IDS_WIDTH) break
    shown.push(id)
  }
  return shown
}

const total = (counts?: Counts) => (counts ?? []).reduce((sum, n) => sum + n, 0)

/** What a screen reader hears for a version: the cells read in a row, comma-separated. */
function spoken(option: VersionOption): string {
  const counts = option.analysed && option.counts
    ? total(option.counts) === 0
      ? "0 known CVEs"
      : option.counts.flatMap((n, i) => (n > 0 ? [`${n.toLocaleString("en-US")} ${SEVERITY_WORDS[i]}`] : [])).join(" ")
    : "Not analysed"
  const ids = option.cves ?? []
  const shown = shownIds(ids)
  const more = ids.length - shown.length
  const named = ids.length > 0 ? `${shown.join(" ")}${more > 0 ? ` and ${more} more` : ""}` : undefined
  return [option.version, counts, named, option.age ?? "no date", option.blocked ?? option.label].filter(Boolean).join(", ")
}

/** The version's count against the pin's worst, in the tone of its worst severity; the words beside it carry the count. */
function Bar({ counts, worst }: { counts?: Counts; worst: number }) {
  const n = total(counts)
  const tone = BAR_TONE[(counts ?? []).findIndex((count) => count > 0)]
  return (
    <span data-bar aria-hidden="true" className="flex h-1.5 w-9 flex-none overflow-hidden rounded-full bg-sel">
      {n > 0 ? <span className={cn("block h-full", tone)} style={{ width: `${Math.round((n / worst) * 100)}%` }} /> : null}
    </span>
  )
}

/** The version's first CVE ids and how many more, on one line under its counts. */
function CveIds({ ids }: { ids: string[] }) {
  const shown = shownIds(ids)
  const more = ids.length - shown.length
  return (
    <span data-cve-ids className="flex min-w-0 items-center gap-x-2 text-xs leading-[15px] whitespace-nowrap text-ink-2">
      {shown.map((id) => (
        <span key={id} className="font-mono [font-variant-ligatures:none]">
          {id}
        </span>
      ))}
      {more > 0 ? <span className="figure text-muted">{`+${more}`}</span> : null}
    </span>
  )
}

function Counted({ option, worst }: { option: VersionOption; worst: number }) {
  const counts = (
    <span className="flex min-w-0 items-center gap-2.5">
      <Bar counts={option.counts} worst={worst} />
      {option.analysed && option.counts ? <SeverityCounts vector={option.counts} /> : <span className="text-[13px] text-muted">Not analysed</span>}
    </span>
  )
  if (!option.analysed || !option.cves?.length) return <span className="min-w-0 pr-2">{counts}</span>
  return (
    <span className="flex min-w-0 flex-col pr-2">
      {counts}
      <CveIds ids={option.cves} />
    </span>
  )
}

function Note({ option }: { option: VersionOption }) {
  if (option.blocked) {
    return (
      <span className="inline-flex h-[22px] items-center gap-1 rounded-full border border-warn-line bg-warn-tint px-2 text-xs font-medium whitespace-nowrap text-warn">
        <PackageX aria-hidden="true" className="size-3.5 flex-none" />
        {option.blocked}
      </span>
    )
  }
  if (option.label === "Proposed") {
    return (
      <span className="inline-flex h-[22px] items-center gap-1 rounded-full border border-info-line bg-info-tint px-2 text-xs font-medium whitespace-nowrap text-info">
        <Sparkle aria-hidden="true" className="size-3.5 flex-none" />
        Proposed
      </span>
    )
  }
  return option.label === "Current" ? <span className="text-[12.5px] text-muted">Current</span> : null
}

/** The mark under a row's version when the developer picked a version other than the proposed one. */
export function YourChoice() {
  return (
    <span className="mt-0.5 flex h-[22px] w-max items-center gap-1 rounded-full border border-info-line bg-info-tint px-2 text-xs font-medium text-info">
      <UserRound aria-hidden="true" className="size-3.5 flex-none" />
      Your choice
    </span>
  )
}

/**
 * A pin's versions opened in place: one radio per version of its line, key versions first, each with a bar
 * scaled to the worst count among them; Show all adds the rest of the line, and the jump sits under its own
 * heading with Jump, which a pick in place never takes.
 */
export function VersionList({ pin, options, jump, chosen, onChoose, onJump, counted }: { pin: string; options: VersionOption[]; jump?: VersionOption; chosen: string; onChoose: (v: string) => void; onJump?: () => void; counted?: string }) {
  const [all, setAll] = useState(false)
  const name = useId()
  const worst = Math.max(1, ...[...options, ...(jump ? [jump] : [])].map((option) => total(option.counts)))
  const shown = all ? options : options.filter((option) => option.key || option.version === chosen)
  const newer = options.filter((option) => option.label !== "Current").length
  const current = options.find((option) => option.label === "Current")?.version ?? ""
  const th = "text-xs font-semibold text-muted"
  return (
    <div className="animate-fade pt-0.5 pb-2.5">
      <div aria-hidden="true" className={cn(GRID, "min-h-8 border-b border-rule-2")}>
        <span />
        <span className={th}>Version</span>
        <span className={th}>Known CVEs</span>
        <span className={th}>Release age</span>
        <span />
      </div>
      <div role="radiogroup" aria-label={`Version of ${pin}`}>
        {shown.map((option) => {
          const checked = option.version === chosen
          return (
            <label
              key={option.version}
              className={cn(
                GRID,
                "min-h-9 border-b border-rule text-[13px]",
                checked && "rounded-lg border-transparent ring-1 ring-ink ring-inset",
                option.blocked ? "cursor-not-allowed text-muted" : "cursor-pointer [@media(hover:hover)_and_(pointer:fine)]:hover:bg-hover",
              )}
            >
              <span className="flex justify-center">
                <input type="radio" name={name} value={option.version} aria-label={spoken(option)} checked={checked} disabled={option.blocked !== undefined} onChange={() => {
                    if (!option.blocked) onChoose(option.version)
                  }} className="size-4 accent-ink" />
              </span>
              <span className={cn(mono, option.blocked ? "font-medium text-muted line-through decoration-faint" : "font-semibold text-ink")}>{option.version}</span>
              <Counted option={option} worst={worst} />
              <span className="text-ink-2">{option.age ?? "no date"}</span>
              <span className="flex justify-end pr-2">
                <Note option={option} />
              </span>
            </label>
          )
        })}
      </div>
      {counted ? (
        <p data-counted className="pt-1.5 text-xs text-muted">
          {counted}
        </p>
      ) : null}
      {shown.length < options.length || all ? (
        <div className="border-t border-rule-2 pt-2">
          <Button type="button" variant="outline" size="sm" aria-expanded={all} onClick={() => setAll(!all)}>
            {all ? <ChevronsUp aria-hidden="true" /> : <ChevronsDown aria-hidden="true" />}
            {all ? "Key versions only" : `Show all ${newer.toLocaleString("en-US")} newer versions`}
          </Button>
        </div>
      ) : null}
      {jump ? (
        <div className="mt-1">
          <h2 className="px-2.5 pt-2.5 pb-1.5 text-xs font-semibold text-muted">{`Outside major ${LINE.exec(current)?.[1] ?? current}`}</h2>
          <div className={cn(GRID, "tinted-info min-h-11 text-[13px]")}>
            <span className="flex justify-center">
              <ArrowUpRight aria-hidden="true" className="size-4 text-info" />
            </span>
            <span className={cn(mono, "font-semibold text-ink")}>{jump.version}</span>
            <Counted option={jump} worst={worst} />
            <span className="text-ink-2">{jump.age ?? "no date"}</span>
            <span className="flex justify-end pr-1.5">
              {onJump ? (
                <Button type="button" variant="outline" size="sm" aria-label={`Jump ${pin} to ${jump.version}`} onClick={onJump}>
                  <ArrowUpRight aria-hidden="true" />
                  Jump
                </Button>
              ) : null}
            </span>
          </div>
        </div>
      ) : null}
    </div>
  )
}
