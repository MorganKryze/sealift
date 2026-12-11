import type { components } from "@/api/schema"
import { releaseAge } from "@/components/session/review-panels"
import { reasonProblem } from "@/lib/requiredReasons"

export type PipAnalysisResult = components["schemas"]["PipAnalysisResult"]
export type PipPackage = components["schemas"]["PipPackage"]
export type PipFinding = components["schemas"]["PipFinding"]
type Reason = components["schemas"]["Reason"]
type PipPin = NonNullable<PipAnalysisResult["pins"]>[number]
type PipCandidate = PipPin["candidates"][number]

export type PipReasonKind = "major-jump" | "cve-without-fix" | "yanked"
/** One reason a pip export asks: one per kind and package. */
export interface PipNeededReason {
  kind: PipReasonKind
  name: string
  /** Where its text lives in useReasons: `${kind}:${name}`. */
  key: string
}
export type PipGroupKey = "no-wheel" | "reasons" | "changed" | "added" | "fix" | "unchanged" | "packages"

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
const KINDS: PipReasonKind[] = ["major-jump", "cve-without-fix", "yanked"]

/**
 * A CVE no version fixes, or whose fixing versions are all blank, as the server reads it; also one whose
 * fixing releases publish no file the target installs, which nobody on this side can take.
 */
export function withoutFix(cve: PipFinding): boolean {
  return cve.noWheelFix !== undefined || !cve.fixedVersions.some((v) => v.trim() !== "")
}

/** The Python a release's Requires-Python asks for, beside the one the target runs: "Python >=3.11.5, the target runs 3.11.2". */
export function pythonNeed(spec: string | undefined, python?: string): string {
  return `${spec ? `Python ${spec}` : "another Python"}${python ? `, the target runs ${python}` : ""}`
}

function needs(pkg: PipPackage, kind: PipReasonKind): boolean {
  if (kind === "major-jump") return pkg.previous?.majorJump === true
  if (kind === "cve-without-fix") return pkg.cves.some(withoutFix)
  return pkg.yanked !== undefined
}

/**
 * The reasons a pip export needs, band by band (major jumps, CVEs with no fix, yanked releases), each in
 * the set's order. A field an analysis from 0.7.0 lacks asks nothing.
 */
export function pipNeededReasons(result: PipAnalysisResult): PipNeededReason[] {
  return KINDS.flatMap((kind) => result.packages.filter((pkg) => needs(pkg, kind)).map((pkg) => ({ kind, name: pkg.name, key: `${kind}:${pkg.name}` })))
}

/** A package the target cannot install: it has no wheel, or the blocking list names it. */
function noWheel(result: PipAnalysisResult, pkg: PipPackage): boolean {
  return !pkg.wheel || result.blocking.some((b) => b.name === pkg.name)
}

/**
 * Each package of the set in one group, first match: no wheel, a reason needed, a pin changed since the
 * previous crossing, added since it, a known CVE a newer release fixes, then unchanged. With no previous
 * crossing recorded, the last two are fix and "packages".
 */
export function pipGroups(result: PipAnalysisResult): Record<PipGroupKey, PipPackage[]> {
  const groups: Record<PipGroupKey, PipPackage[]> = { "no-wheel": [], reasons: [], changed: [], added: [], fix: [], unchanged: [], packages: [] }
  const compared = result.previous !== undefined
  for (const pkg of result.packages) {
    const key: PipGroupKey = noWheel(result, pkg)
      ? "no-wheel"
      : KINDS.some((kind) => needs(pkg, kind))
        ? "reasons"
        : compared && pkg.previous && pkg.previous.version !== pkg.version
          ? "changed"
          : compared && !pkg.previous
            ? "added"
            : pkg.cves.some((cve) => !withoutFix(cve))
              ? "fix"
              : compared
                ? "unchanged"
                : "packages"
    groups[key].push(pkg)
  }
  return groups
}

/** Counts by severity, critical to unknown, each id once. */
export function pipVector(cves: PipFinding[]): number[] {
  const vector = [0, 0, 0, 0, 0]
  const seen = new Set<string>()
  for (const cve of cves) {
    if (seen.has(cve.id)) continue
    seen.add(cve.id)
    const index = SEVERITIES.indexOf(cve.severity.toUpperCase())
    vector[index === -1 ? 4 : index] += 1
  }
  return vector
}

/**
 * The known CVEs of the set, and of the previous crossing when one is recorded: its packages at their
 * versions then, those that left included. `before` is absent with no previous crossing.
 */
export function pipCveTotals(result: PipAnalysisResult): { before?: number[]; after: number[] } {
  const after = pipVector(result.packages.flatMap((pkg) => pkg.cves))
  if (!result.previous) return { after }
  const before = pipVector([...result.packages.flatMap((pkg) => pkg.previous?.cves ?? []), ...(result.removed ?? []).flatMap((pkg) => pkg.cves)])
  return { before, after }
}

/** A reason the archive takes; an empty or refused one still waits. */
export function pipReasonWritten(text: string | undefined): boolean {
  return text !== undefined && text.trim() !== "" && reasonProblem(text) === undefined
}

/**
 * What holds Seal: each package with no wheel, then one name per reason still missing or refused, so a
 * package that needs two reasons is named twice.
 */
export function pipWaiting(result: PipAnalysisResult, reasons: Record<string, string>): { noWheel: string[]; missing: string[] } {
  const blocked = [...result.packages.filter((pkg) => noWheel(result, pkg)).map((pkg) => pkg.name), ...result.blocking.map((b) => b.name)]
  return {
    noWheel: [...new Set(blocked)],
    missing: pipNeededReasons(result)
      .filter((need) => !pipReasonWritten(reasons[need.key]))
      .map((need) => need.name),
  }
}

/** The reasons a pip export request carries, trimmed, in the order they were asked. */
export function pipReasonsToSend(needed: PipNeededReason[], reasons: Record<string, string>): Reason[] {
  return needed.map((need) => ({ kind: need.kind, dependencies: [need.name], text: (reasons[need.key] ?? "").trim() }))
}

/** The name as the requirements file writes it; the normalized name stays the key for every match. */
export function pipName(pkg: { name: string; declared?: string }): string {
  return pkg.declared || pkg.name
}

/** Where a package is pinned: each file and line, each file a 0.7.0 analysis names, or none for a dependency. */
export function pinnedPlaces(pkg: { pinnedAt?: { file: string; line: number }[]; files?: string[] }): string[] {
  if (pkg.pinnedAt && pkg.pinnedAt.length > 0) return pkg.pinnedAt.map((place) => `${place.file}, line ${place.line.toLocaleString("en-US")}`)
  return pkg.files ?? []
}

/** The CPU a wheel is built for, read from its file name's platform tag, or "any". */
export function wheelPlatform(file: string): string {
  const platform = file.replace(/\.whl$/, "").split("-").at(-1) ?? ""
  if (platform === "any") return "any"
  const cpu = platform.match(/(x86_64|aarch64|arm64|armv7l|ppc64le|s390x|i686|amd64|win32|universal2)/)
  return cpu ? cpu[1] : platform
}

/** Counts by severity, critical to unknown. */
export type Counts = number[]

/** A ranked pin on the Review: where the files pin it, the move the selection makes and what it fixes and leaves. */
export type PinRow = {
  /** The normalized name, the key of a selection. */
  name: string
  /** The name as the files write it, when it differs. */
  declared?: string
  /** Each place as file:line. */
  places: string[]
  from: string
  to: string
  fixed: Counts
  left: Counts
  /** The one later version of the line that fixes every CVE left. */
  fixedIn?: string
  /** The chosen version's release age, from the day its file for the target was uploaded. */
  age?: string
  jump?: string
  blocked?: string
}

/** A package no file pins, as the chosen set holds it: from is the set the files pin's version when it changed. */
export type PulledRow = { name: string; from?: string; to: string; via?: string; cves: Counts }

/** Whether the analysis ranked its pins; one written before ranking, or with no pin to rank, reviews as before. */
export function ranked(result: PipAnalysisResult): boolean {
  return (result.pins?.length ?? 0) > 0
}

const LINE = /^\s*v?(?:(\d+)!)?(\d+)/

/**
 * Whether two versions share a pip line: the same epoch, and the same first release segment unless either
 * is 1000 or more, as a calendar version's year is.
 */
export function sameLine(a: string, b: string): boolean {
  const x = LINE.exec(a)
  const y = LINE.exec(b)
  if (!x || !y || Number(x[1] ?? 0) !== Number(y[1] ?? 0)) return false
  const p = Number(x[2])
  const q = Number(y[2])
  return p >= 1000 || q >= 1000 || p === q
}

/**
 * The set the selection ships, as far as the analysis holds it: the proposed set when one resolved, else
 * the set the files pin.
 */
export function chosenSet(result: PipAnalysisResult): PipPackage[] {
  const proposed = result.proposed?.packages ?? []
  return proposed.length > 0 ? proposed : result.packages
}

/** The analysis read with the chosen set as its packages, so the reasons and the wheels are those of what ships. */
export function onChosenSet(result: PipAnalysisResult): PipAnalysisResult {
  return { ...result, packages: chosenSet(result) }
}

/** Orders two severity vectors so the one with more critical, then high, then medium, then low comes first. */
const worstFirst = (a: Counts, b: Counts) => {
  const at = a.findIndex((n, i) => n !== b[i])
  return at === -1 ? 0 : b[at] - a[at]
}

const placed = (pkg?: { pinnedAt?: { file: string; line: number }[] }) => (pkg?.pinnedAt?.length ?? 0) > 0
const placesOf = (places: { file: string; line: number }[]) => places.map((place) => `${place.file}:${place.line}`)

/** The pin's own CVEs the chosen version leaves, as the set holds them, or as its candidate's fixes say for another pick. */
function leftOf(pin: PipPin, own: PipFinding[], to: string, inSet?: PipPackage): PipFinding[] {
  if (to === pin.version) return own
  if (inSet?.version === to) return inSet.cves
  const fixes = new Set(pin.candidates.find((c) => c.version === to)?.fixes ?? [])
  return own.filter((cve) => !fixes.has(cve.id))
}

/** The lowest unblocked candidate of the line, newer than the chosen version, that fixes every CVE left. */
function fixedInOf(pin: PipPin, to: string, left: PipFinding[]): string | undefined {
  if (left.length === 0) return undefined
  // Candidates come newest first, so the ones newer than the chosen version come before it.
  const at = pin.candidates.findIndex((c) => c.version === to)
  const newer = at === -1 ? pin.candidates : pin.candidates.slice(0, at)
  const fixes = (c: PipCandidate) => left.every((cve) => c.fixes?.includes(cve.id))
  return [...newer].reverse().find((c) => !c.blocks?.length && sameLine(pin.version, c.version) && fixes(c))?.version
}

/**
 * The Review of a ranked analysis: each pin the reasons block does not hold, updated when the selection
 * moves it (a pin the selection does not name moves as the proposal does), kept on its major when it
 * stays and has a jump, unchanged otherwise; the packages no file pins, the changed ones first; and the
 * known CVEs before (the previous crossing's set, else the set the files pin) and after (the chosen set).
 */
export function pinGroups(result: PipAnalysisResult, selection: Record<string, string>, now: Date = new Date()): { updated: PinRow[]; kept: PinRow[]; unchanged: PinRow[]; pulledIn: PulledRow[]; before: Counts; after: Counts } {
  const pins = result.pins ?? []
  const set = chosenSet(result)
  const written = new Map(result.packages.map((pkg) => [pkg.name, pkg]))
  const inSet = new Map(set.map((pkg) => [pkg.name, pkg]))
  const held = new Set(pipNeededReasons(onChosenSet(result)).map((need) => need.name))
  const groups = { updated: [] as PinRow[], kept: [] as PinRow[], unchanged: [] as PinRow[] }
  const leftAll: PipFinding[] = []
  for (const pin of pins) {
    const own = written.get(pin.name)?.cves ?? []
    const to = selection[pin.name] ?? pin.proposed ?? pin.version
    const left = leftOf(pin, own, to, inSet.get(pin.name))
    leftAll.push(...left)
    if (held.has(pin.name)) continue
    const stays = new Set(left.map((cve) => cve.id))
    const uploaded = pin.candidates.find((c) => c.version === to)?.uploaded
    const row: PinRow = {
      name: pin.name,
      ...(written.get(pin.name)?.declared ? { declared: written.get(pin.name)?.declared } : {}),
      places: placesOf(pin.places),
      from: pin.version,
      to,
      fixed: pipVector(own.filter((cve) => !stays.has(cve.id))),
      left: pipVector(left),
      ...(fixedInOf(pin, to, left) ? { fixedIn: fixedInOf(pin, to, left) } : {}),
      ...(to !== pin.version && uploaded ? { age: releaseAge(uploaded, now) } : {}),
      ...(pin.jump ? { jump: pin.jump } : {}),
    }
    groups[to !== pin.version ? "updated" : pin.jump ? "kept" : "unchanged"].push(row)
  }
  // A pinned package the ranking left alone stays as its file writes it.
  const rankedNames = new Set(pins.map((pin) => pin.name))
  for (const pkg of set) {
    if (rankedNames.has(pkg.name) || !placed(pkg) || held.has(pkg.name)) continue
    groups.unchanged.push({ name: pkg.name, ...(pkg.declared ? { declared: pkg.declared } : {}), places: placesOf(pkg.pinnedAt ?? []), from: pkg.version, to: pkg.version, fixed: pipVector([]), left: pipVector(pkg.cves) })
  }
  groups.unchanged.sort((a, b) => a.name.localeCompare(b.name))
  groups.updated.sort((a, b) => worstFirst(a.fixed, b.fixed) || a.name.localeCompare(b.name))
  const pulledIn: PulledRow[] = set
    .filter((pkg) => !rankedNames.has(pkg.name) && !placed(pkg))
    .map((pkg) => {
      const was = written.get(pkg.name)?.version
      return { name: pkg.name, ...(was !== undefined && was !== pkg.version ? { from: was } : {}), to: pkg.version, ...(pkg.via?.[0] ? { via: pkg.via[0] } : {}), cves: pipVector(pkg.cves) }
    })
    .sort((a, b) => Number(b.from !== undefined) - Number(a.from !== undefined) || a.name.localeCompare(b.name))
  const before = result.previous
    ? pipVector([...result.packages.flatMap((pkg) => pkg.previous?.cves ?? []), ...(result.removed ?? []).flatMap((pkg) => pkg.cves)])
    : pipVector(result.packages.flatMap((pkg) => pkg.cves))
  const after = pipVector([...leftAll, ...set.filter((pkg) => !rankedNames.has(pkg.name)).flatMap((pkg) => pkg.cves)])
  return { ...groups, pulledIn, before, after }
}
