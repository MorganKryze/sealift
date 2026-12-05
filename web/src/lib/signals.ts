import type { components } from "@/api/schema"

export type Signal = components["schemas"]["PackageSignal"]
export type Source = components["schemas"]["SignalSource"]
export type SignalKind = "new-publisher" | "provenance-gone" | "look-alike" | "new-package" | "install-script"

/** The kinds from the one that weighs most to the one that weighs least, as the server orders them. */
export const KINDS: SignalKind[] = ["new-publisher", "provenance-gone", "look-alike", "new-package", "install-script"]

const KIND_WORDS: Record<SignalKind, string> = {
  "new-publisher": "New publisher",
  "provenance-gone": "Provenance gone",
  "look-alike": "Look-alike name",
  "new-package": "New package",
  "install-script": "Install script",
}

const COUNT = new Intl.NumberFormat("en-US")
const plural = (n: number, one: string, many: string) => `${COUNT.format(n)} ${n === 1 ? one : many}`
const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

/** The words a screen gives a kind. */
export const kindWords = (kind: SignalKind): string => KIND_WORDS[kind]

/**
 * Signalled packages worst first, as the server orders them: more signals first, then the earliest kind in
 * KINDS, then the newest publication, then name and version. The rows given stay as they are.
 */
export function orderSignalled<T extends { name: string; version: string; published?: string; signals: { kind: SignalKind }[] }>(rows: T[]): T[] {
  const worst = (row: T) => Math.min(KINDS.length, ...row.signals.map((s) => KINDS.indexOf(s.kind)))
  return [...rows].sort((a, b) => b.signals.length - a.signals.length || worst(a) - worst(b) || compare(b.published ?? "", a.published ?? "") || compare(a.name, b.name) || compare(a.version, b.version))
}

/**
 * The signalled rows in suites by their count of signals, each labelled with what it counts; with twoOrMore, two
 * suites only: two signals or more, then one. Rows with no signal belong to no suite. The rows' order is kept.
 */
export function suites<T extends { signals: unknown[] }>(rows: T[], twoOrMore = false): { label: string; rows: T[] }[] {
  const byCount = new Map<number, T[]>()
  for (const row of rows) {
    const n = row.signals.length
    if (n === 0) continue
    const key = twoOrMore ? Math.min(n, 2) : n
    byCount.set(key, [...(byCount.get(key) ?? []), row])
  }
  return [...byCount.entries()]
    .sort(([a], [b]) => b - a)
    .map(([n, list]) => ({ label: `${plural(list.length, "package", "packages")} with ${twoOrMore && n === 2 ? "2 signals or more" : plural(n, "signal", "signals")}`, rows: list }))
}

const UTC_DAY = /^\d{4}-\d{2}-\d{2}$/

/**
 * A date as the screens give it: the day and month, the year only when it is not this one. A UTC day reads as
 * that day wherever the viewer sits; an instant reads in the viewer's zone.
 */
export function dayWords(value: string, now = new Date()): string {
  const date = new Date(value)
  const zone = UTC_DAY.test(value) ? "UTC" : undefined
  const year = (d: Date) => new Intl.DateTimeFormat("en-GB", { year: "numeric", timeZone: zone }).format(d)
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: zone, ...(year(date) === year(now) ? {} : { year: "numeric" }) }).format(date)
}

/** A date as a file keeps it, YYYY-MM-DD: a UTC day as it is, an instant as its UTC day, anything else as given. */
export function isoDay(value: string): string {
  if (UTC_DAY.test(value)) return value
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toISOString().slice(0, 10)
}

/** The calendar days from a date to now, counted as dayWords reads it: a UTC day in UTC, an instant in the viewer's zone. */
export function daysSince(value: string, now = new Date()): number {
  const zone = UTC_DAY.test(value) ? "UTC" : undefined
  const day = (d: Date) => Date.parse(new Intl.DateTimeFormat("en-CA", { year: "numeric", month: "2-digit", day: "2-digit", timeZone: zone }).format(d))
  return Math.round((day(now) - day(new Date(value))) / 86_400_000)
}

// The hosts sealift reads by default, in the words the screens give them; any other host is the deployment's own.
const HOST_WORDS: Record<string, string> = { "registry.npmjs.org": "npm registry", "pypi.org": "PyPI" }

/**
 * Where a signal's facts come from, in words: the default registry and index by name, any other host as itself, the
 * popular list by the ecosystem's downloads and its date, a project with the day of its crossing, each date as day gives it.
 */
export function sourceWords(source: Source, ecosystem: "npm" | "pip" = "npm", day: (value: string) => string = (value) => dayWords(value)): string {
  if (source.kind === "popular") {
    const date = source.list?.split(" ")[0] ?? ""
    const list = `${ecosystem === "pip" ? "PyPI" : "npm"} downloads`
    return UTC_DAY.test(date) ? `${list}, ${day(date)}` : list
  }
  if (source.kind === "project") return source.crossing && UTC_DAY.test(source.crossing) ? `${source.project ?? ""}, ${day(source.crossing)}` : (source.project ?? "")
  return source.host ? (HOST_WORDS[source.host] ?? source.host) : ""
}
