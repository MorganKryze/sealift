import type { Lookup } from "@/api/adds"

/** The most packages one add holds, missing peers included. */
export const MAX_ADD_PACKAGES = 50

export type Ecosystem = "npm" | "pip"

/** One package of an add as Check shows it: the name as typed, then its lookup once it arrives. */
export type AddRow = { key: string; typed: string; name: string; version?: string; state: "looking-up" | Lookup["state"]; lookup?: Lookup }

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

/** Known CVEs of a lookup by severity, critical to low. */
export function cveCounts(lookup?: Lookup): [number, number, number, number] {
  const counts: [number, number, number, number] = [0, 0, 0, 0]
  for (const cve of lookup?.tree?.cves ?? []) {
    const at = SEVERITIES.indexOf(cve.severity.toUpperCase() as (typeof SEVERITIES)[number])
    if (at >= 0) counts[at]++
  }
  return counts
}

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
