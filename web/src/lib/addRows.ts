import type { Lookup } from "@/api/adds"
import type { Analysis, ProjectSummary } from "@/api/projects"

/** The most packages one add holds, missing peers included. */
export const MAX_ADD_PACKAGES = 50

export type Ecosystem = "npm" | "pip"

type PeerConflict = NonNullable<Lookup["tree"]>["peers"][number]

/**
 * One package of an add as Check shows it: the name as typed, then its lookup once it arrives. `peers` keeps the
 * conflicts of its newest version once the row is looked up again at a version that takes the project's peer.
 */
export type AddRow = { key: string; typed: string; name: string; version?: string; state: "looking-up" | Lookup["state"]; lookup?: Lookup; peers?: PeerConflict[] }

/** A peer the project holds that the newest version of added packages asks for at another version. */
export type Conflict = {
  peer: string
  projectVersion: string
  needed: string
  range: string
  /** newest is the version the row took; named marks one older than the package's newest. */
  packages: { name: string; newest: string; accepting?: string; named?: boolean }[]
  moves: { name: string; from: string; to: string }[]
}

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const

// pip compares names after PEP 503 normalization, so Charset_Normalizer and charset-normalizer are one package.
const keyOf = (name: string, ecosystem: Ecosystem) => (ecosystem === "pip" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name)

/** Splits typed or pasted text on commas, spaces and line breaks, reading `name@version` for npm and `name==version` for pip. */
export function parseNames(text: string, ecosystem: Ecosystem): { typed: string; name: string; version?: string }[] {
  return text
    .split(/[\s,]+/)
    .filter((typed) => typed !== "")
    .map((typed) => {
      // A scoped npm name starts with @, so only an @ after the first character opens a version.
      const at = ecosystem === "npm" ? typed.lastIndexOf("@") : typed.indexOf("==")
      if (at <= 0) return { typed, name: typed }
      const version = typed.slice(at + (ecosystem === "npm" ? 1 : 2))
      return version === "" ? { typed, name: typed.slice(0, at) } : { typed, name: typed.slice(0, at), version }
    })
}

/** Appends the names of text as rows looking up, in the order given, skipping a name already listed, up to the bound. */
export function addNames(rows: AddRow[], text: string, ecosystem: Ecosystem): { rows: AddRow[]; notAdded: number } {
  const next = [...rows]
  let notAdded = 0
  for (const parsed of parseNames(text, ecosystem)) {
    const key = keyOf(parsed.name, ecosystem)
    if (next.some((row) => row.key === key)) continue
    if (next.length >= MAX_ADD_PACKAGES) {
      notAdded++
      continue
    }
    next.push({ key, ...parsed, state: "looking-up" })
  }
  return { rows: notAdded === 0 && next.length === rows.length ? rows : next, notAdded }
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

/** A row Analyse cannot take as it stands: the developer removes it or picks another version. */
export const needsFix = (row: AddRow) => row.state === "unknown" || row.state === "too-new" || row.state === "malformed" || (row.state === "not-available" && !row.lookup?.version)

/** What keeps Analyse disabled, in words, or undefined when nothing does. */
export function blockingWords(rows: AddRow[], missingPeers: number): string | undefined {
  if (rows.length === 0) return "Add a package first"
  const looking = rows.filter((row) => row.state === "looking-up").length
  if (looking === rows.length) return `Looking up ${plural(looking, "package", "packages")}`
  if (looking > 0) return `Looking up ${looking} of ${plural(rows.length, "package", "packages")}`
  const fix = rows.filter(needsFix).length
  if (fix > 0) return `${plural(fix, "package", "packages")} to fix first`
  if (missingPeers > 0) return `${plural(missingPeers, "peer dependency", "peer dependencies")} to add first`
  return undefined
}

/** CVEs by severity, critical to low. */
export function severityCounts(cves: { severity: string }[]): [number, number, number, number] {
  const counts: [number, number, number, number] = [0, 0, 0, 0]
  for (const cve of cves) {
    const at = SEVERITIES.indexOf(cve.severity.toUpperCase() as (typeof SEVERITIES)[number])
    if (at >= 0) counts[at]++
  }
  return counts
}

/** Known CVEs of a lookup by severity, critical to low. */
export const cveCounts = (lookup?: Lookup) => severityCounts(lookup?.tree?.cves ?? [])

/** The legend's totals, over the rows whose lookup has answered. */
export function legendTotals(rows: AddRow[]): { packages: number; cves: [number, number, number, number]; hidden: number } {
  const resolved = rows.filter((row) => row.state !== "looking-up")
  const cves: [number, number, number, number] = [0, 0, 0, 0]
  for (const row of resolved) cveCounts(row.lookup).forEach((n, i) => (cves[i] += n))
  return { packages: resolved.length, cves, hidden: resolved.reduce((sum, row) => sum + (row.lookup?.tree?.hidden.length ?? 0), 0) }
}

/** A licence's first identifier and how many more an SPDX expression joins to it; any other text reads whole. */
export function licenceShown(expression: string): { first: string; more: number } {
  const parts = expression
    .replace(/[()]/g, " ")
    .split(/\s+(?:OR|AND|WITH)\s+/)
    .map((part) => part.trim())
    .filter((part) => part !== "")
  if (parts.length < 2) return { first: expression, more: 0 }
  return { first: parts[0], more: parts.length - 1 }
}

/** Joins names as a sentence does: "a", "a and b", "a, b and c". */
export const andList = (list: string[]) => (list.length < 2 ? list.join("") : `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`)
const major = (version: string) => version.split(".")[0]

/** The peer conflicts of the rows, one per peer, with the packages that need it; `held` gives the project's versions a move starts from. */
export function conflictsOf(rows: AddRow[], held: Record<string, string> = {}): Conflict[] {
  const byPeer = new Map<string, Conflict>()
  for (const row of rows) {
    for (const found of row.peers ?? row.lookup?.tree?.peers ?? []) {
      const conflict = byPeer.get(found.peer) ?? { peer: found.peer, projectVersion: found.projectVersion, needed: found.needed ?? "", range: found.range, packages: [], moves: [] }
      byPeer.set(found.peer, conflict)
      const top = row.lookup?.majors?.[0]
      // A name alone takes the newest; a named version may be older than it.
      const named = row.version === found.version && row.name === found.dependency && top !== undefined && top !== found.version
      if (!conflict.packages.some((p) => p.name === found.dependency))
        conflict.packages.push({ name: found.dependency, newest: found.version, ...(found.accepting ? { accepting: found.accepting } : {}), ...(named ? { named } : {}) })
      for (const move of found.moves ?? []) {
        if (conflict.moves.some((m) => m.name === move.name)) continue
        conflict.moves.push({ name: move.name, from: held[move.name] ?? (move.name === found.peer ? found.projectVersion : ""), to: move.version })
      }
    }
  }
  return [...byPeer.values()]
}

/** The peers added packages ask for that neither the project nor the add holds, each once with every package that asks. */
export function missingPeersOf(rows: AddRow[]): { peer: string; version: string; askedBy: string[] }[] {
  const listed = new Set(rows.map((row) => row.lookup?.name ?? row.name))
  const byPeer = new Map<string, { peer: string; version: string; askedBy: string[] }>()
  for (const row of rows) {
    for (const missing of row.lookup?.tree?.missing ?? []) {
      if (listed.has(missing.peer)) continue
      const entry = byPeer.get(missing.peer) ?? { peer: missing.peer, version: missing.version ?? "", askedBy: [] }
      byPeer.set(missing.peer, entry)
      for (const asker of missing.askedBy) if (!entry.askedBy.includes(asker)) entry.askedBy.push(asker)
    }
  }
  return [...byPeer.values()]
}

/** What the choice not taken would do, in one sentence. */
export function otherChoiceWords(conflict: Conflict, keptProject: boolean): string {
  if (keptProject) {
    const moved = conflict.moves.length > 0 ? conflict.moves.map((m) => m.name) : [conflict.peer]
    return major(conflict.needed) !== major(conflict.projectVersion) ? `The other choice is a major jump for ${andList(moved)}.` : `The other choice moves ${andList(moved)} to ${conflict.needed}.`
  }
  const older = conflict.packages.filter((p) => p.accepting)
  const none = conflict.packages.filter((p) => !p.accepting)
  if (none.length === 0) return `The other choice takes ${andList(older.map((p) => `${p.name} ${p.accepting}`))}.`
  const kept = `keeps ${andList(none.map((p) => `${p.name} ${p.newest}`))}, which ${none.length === 1 ? "asks" : "ask"} for ${conflict.peer} ${conflict.range}: Review asks a reason`
  return older.length === 0 ? `The other choice ${kept}.` : `The other choice takes ${andList(older.map((p) => `${p.name} ${p.accepting}`))} and ${kept}.`
}

const crossedAt = (project: ProjectSummary) => (project.lastAnalysis ? new Date(project.lastAnalysis.createdAt).getTime() : -Infinity)

/** Projects by their latest crossing, newest first, then by id; a project never crossed comes last. */
export function projectsByLatestCrossing(projects: ProjectSummary[]): ProjectSummary[] {
  return [...projects].sort((a, b) => crossedAt(b) - crossedAt(a) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
}

/** The packages of the set a crossing read: an add's unchanged and named ones, an update's dependencies or resolved pip set. */
export function packageCount(analysis?: Analysis): number | undefined {
  const add = analysis?.result?.add ?? analysis?.pipResult?.add
  if (add) return add.unchanged + add.packages.filter((p) => !p.via).length
  return analysis?.result?.dependencies?.length ?? analysis?.pipResult?.packages?.length
}
