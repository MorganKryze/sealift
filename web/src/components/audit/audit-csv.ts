import { crossingLabel, localDay } from "@/components/import/archive-row"
import { reportAddress } from "@/components/report/report"
import type { Audit } from "@/import/api/queries"
import { dayWords, isoDay, kindWords, sourceWords } from "@/lib/signals"

export type AuditRow = Audit["imports"][number]
export type Carried = NonNullable<AuditRow["review"]["carried"]>[number]
export type CarriedSignal = NonNullable<Carried["facts"]>[number]

export const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const

const COUNT = new Intl.NumberFormat("en-US")
export const plural = (n: number, one: string, many = `${one}s`) => `${COUNT.format(n)} ${n === 1 ? one : many}`
const sum = (values: number[]) => values.reduce((total, n) => total + n, 0)

/** A month, YYYY-MM, as the page names it: "November 2026". */
export function monthName(month: string): string {
  const [year, m] = month.split("-").map(Number)
  return new Intl.DateTimeFormat("en-GB", { month: "long", year: "numeric" }).format(new Date(year, m - 1, 1))
}

/** Whether a row counts in the month's head and foot: complete in Nexus, with the CVE figures before and after. */
export function counted(row: AuditRow): boolean {
  const { inNexus, total } = row.packages
  return row.outcome === "complete" && total > 0 && inNexus === total && row.review.figures?.cvesAfter !== undefined
}

/** How many CVEs, jumped packages, signals, yanked releases, peer conflicts, pins or dependencies not carried a carried item stands for. */
const weight = (item: Carried) => (item.kind === "cve" ? item.ids?.length || 1 : item.kind === "jump" ? item.moves || 1 : item.kind === "signal" ? item.signals || 1 : 1)

/** Words in pieces, a signal count marked so a screen can show it in amber. */
export type Words = { text: string; signal?: boolean }[]

/** The words as plain text. */
export const wordsText = (words: Words) => words.map((w) => w.text).join("")

function carriedParts(items: Carried[]): Words {
  const of = (kind: Carried["kind"]) => sum(items.filter((i) => i.kind === kind).map(weight))
  const parts: Words = []
  if (of("cve") > 0) parts.push({ text: plural(of("cve"), "known CVE") })
  if (of("jump") > 0) parts.push({ text: plural(of("jump"), "major jump") })
  if (of("yanked") > 0) parts.push({ text: plural(of("yanked"), "yanked release") })
  if (of("peer") > 0) parts.push({ text: plural(of("peer"), "peer conflict") })
  if (of("missing") > 0) parts.push({ text: plural(of("missing"), "dependency not in the archive", "dependencies not in the archive") })
  if (of("signal") > 0) parts.push({ text: plural(of("signal"), "signal"), signal: true })
  if (of("pin") > 0) parts.push({ text: plural(of("pin"), "pin") })
  return parts
}

/**
 * What a carried item is, as its opened row names it: "1 known CVE", "major jump · 3 packages", "peer conflict · react ^18.0.0, project 19.1.0",
 * "1 dependency not in the archive", "2 signals", "pin · the resolve would have taken 2.9.4", "yanked release".
 */
export function carriedLabel(item: Carried): string {
  switch (item.kind) {
    case "cve":
      return plural(weight(item), "known CVE")
    case "jump":
      return `major jump · ${plural(weight(item), "package")}`
    case "peer":
      return item.peer ? `peer conflict · ${item.peer.name} ${item.peer.range}, project ${item.peer.projectVersion}` : "peer conflict"
    case "missing":
      return "1 dependency not in the archive"
    case "signal":
      return plural(weight(item), "signal")
    case "pin":
      return item.from ? `pin · the resolve would have taken ${item.from}` : "pin"
    case "yanked":
      return "yanked release"
  }
}

/** A signal's fact in short, as an opened row gives it: "by fui-release", "no attestation", "postinstall added", or nothing when it was not read. */
export function shortFact({ kind, fact }: CarriedSignal, day: (value: string) => string = (value) => dayWords(value)): string {
  switch (kind) {
    case "new-publisher":
      if (fact.role) return `${fact.role} ${fact.account ?? ""}${fact.others ? ` and ${plural(fact.others, "other role")}` : ""} added`
      return fact.account ? `by ${fact.account}` : ""
    case "provenance-gone":
      return fact.attested ? `built from ${fact.repository ?? "another repository"}` : "no attestation"
    case "look-alike":
      return fact.like ? `like ${fact.like}` : ""
    case "new-package":
      return fact.created ? `created ${day(fact.created)}` : ""
    case "install-script":
      return `${fact.script ?? "install"} added`
  }
}

/** When and where a signal was seen: "seen 1 Dec · npm registry"; day words each date. */
const seenStamp = (signal: CarriedSignal, ecosystem: Ecosystem, day: (value: string) => string = (value) => dayWords(value)) => `seen ${day(signal.seen)} · ${sourceWords(signal.source, ecosystem, day)}`

/** A package's seen stamps, each once, in its signals' order. */
export const seenStamps = (signals: CarriedSignal[], ecosystem: Ecosystem): string[] => [...new Set(signals.map((s) => seenStamp(s, ecosystem)))]

type Ecosystem = "npm" | "pip"

/** Joins carried parts, adding the items the audit left out of the answer to bound it. */
function withMore(parts: Words, more: number): Words {
  const joined = parts.flatMap((part, i) => (i === 0 ? [part] : [{ text: ", " }, part]))
  if (more === 0) return joined.length > 0 ? joined : [{ text: "0" }]
  return parts.length > 0 ? [...joined, { text: `, and ${plural(more, "more carried item")}` }] : [{ text: plural(more, "carried item") }]
}

/** Whether a row's record says its signals were not checked: a review sealed before signals, or a record that kept figures only. */
export const signalsNotChecked = (row: AuditRow) => (row.review.state === "kept" || row.review.state === "figures") && !row.review.signalsChecked

/** What a row carried with a reason, in pieces: "1 known CVE, 2 major jumps, 3 signals", "0", or why the record cannot say. */
export function carriedPieces(row: AuditRow): Words {
  const { state, figures, carried } = row.review
  if (state === "not-read") return [{ text: "Not read" }]
  if (state === "kept") return withMore(carriedParts(carried ?? []), row.review.carriedMore ?? 0)
  if (state === "figures" && figures) {
    const parts = figures.jumps > 0 ? [plural(figures.jumps, "major jump")] : []
    if (figures.carried > 0) parts.push("carried CVEs not recorded")
    return [{ text: parts.join(", ") || "0" }]
  }
  return [{ text: "Not recorded" }]
}

/** What a row carried with a reason, in words: "1 known CVE, 2 major jumps, 1 peer conflict", "0", or why the record cannot say. */
export const carriedWords = (row: AuditRow): string => wordsText(carriedPieces(row))

/** The words a row's CVE cells take when its record holds no figures. */
export const noFigures = (row: AuditRow) => (row.review.state === "not-read" ? "Not read" : "Not recorded")

/** A row's result: its word, its tone, and the packages not in Nexus for a failed one. */
export function resultOf(row: AuditRow): { label: string; tone: "ok" | "bad" | "warn" | "neutral"; missing?: number } {
  const missing = row.packages.total - row.packages.inNexus
  switch (row.outcome) {
    case "complete":
      return missing > 0 ? { label: "Failed", tone: "bad", missing } : { label: "In Nexus", tone: "ok" }
    case "incomplete":
      return { label: "Failed", tone: "bad", missing }
    case "refused":
      return { label: "Refused", tone: "bad" }
    case "cancelled":
      return { label: "Cancelled", tone: "warn" }
    case "interrupted":
      return { label: "Interrupted", tone: "warn" }
    case "queued":
    case "running":
      return { label: "In progress", tone: "neutral" }
    default:
      return { label: "Not recorded", tone: "neutral" }
  }
}

/** A row's crossing name, as its report heads it, or its archive's file name when the record names no project. */
export function crossingName(row: AuditRow, rows: AuditRow[]): string {
  const project = row.crossing?.project
  if (!project) return row.file
  const day = localDay(row.createdAt)
  const sameDay = rows.filter((r) => r.crossing?.project === project && localDay(r.createdAt) === day).map((r) => r.createdAt)
  return crossingLabel(project, row.createdAt, sameDay)
}

/** The month's head and foot, over the counted rows only. */
export function monthTotals(rows: AuditRow[]) {
  const shown = rows.filter(counted)
  const before = SEVERITIES.map((_, i) => sum(shown.map((r) => r.review.figures?.cvesBefore[i] ?? 0)))
  const after = SEVERITIES.map((_, i) => sum(shown.map((r) => r.review.figures?.cvesAfter?.[i] ?? 0)))
  const items = shown.flatMap((r) => r.review.carried ?? [])
  const recordedJumps = sum(shown.filter((r) => r.review.state === "figures").map((r) => r.review.figures?.jumps ?? 0))
  const parts = carriedParts([...items, ...(recordedJumps > 0 ? [{ kind: "jump" as const, subject: "", moves: recordedJumps, reason: "" }] : [])])
  const unrecorded = shown.filter((r) => r.review.state === "figures" && (r.review.figures?.carried ?? 0) > 0).length
  const carried: Words = [...withMore(parts, sum(shown.map((r) => r.review.carriedMore ?? 0))), ...(unrecorded > 0 ? [{ text: `; carried CVEs not recorded for ${plural(unrecorded, "import")}` }] : [])]
  return {
    before, after, carried,
    unchecked: shown.filter(signalsNotChecked).length,
    imports: shown.length,
    packages: sum(shown.map((r) => r.packages.total)),
    people: new Set(shown.map((r) => r.importer)).size,
    notCounted: rows.length - shown.length,
  }
}

/** What the total row says of the imports, as the screen's foot and the note under it do. */
function footing(t: { imports: number; notCounted: number }, more: number, damaged: number): string {
  const parts = [`${plural(t.imports, "import")} counted`, `${plural(t.notCounted, "import")} not counted`]
  if (more > 0) parts.push(`${plural(more, "more import")} left out`)
  if (damaged > 0) parts.push(`${plural(damaged, "record")} could not be read`)
  return parts.join("; ")
}

/** One CSV cell: a number as is; text quoted per RFC 4180, a leading =, +, -, @, tab or carriage return turned into text by an apostrophe. */
export function csvCell(value: string | number): string {
  if (typeof value === "number") return String(value)
  const text = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value
  return `"${text.replaceAll('"', '""')}"`
}

/** A time as RFC 3339 in a zone, with that zone's offset: "2026-11-26T01:41:00-08:00". */
function rfc3339(at: string, timeZone: string): string {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "longOffset",
  }).formatToParts(new Date(at))
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? ""
  const offset = get("timeZoneName").replace("GMT", "") || "+00:00"
  return `${get("year")}-${get("month")}-${get("day")}T${get("hour")}:${get("minute")}:${get("second")}${offset}`
}

/** A signal item's facts as the CSV writes them, each signal with its kind, fact and seen stamp, every date as YYYY-MM-DD. */
function signalFacts(item: Carried, ecosystem: Ecosystem): string {
  if (!item.facts) return "facts not recorded"
  return item.facts.map((s) => [kindWords(s.kind), shortFact(s, isoDay), seenStamp(s, ecosystem, isoDay)].filter(Boolean).join(", ")).join("; ")
}

function itemLine(item: Carried, ecosystem: Ecosystem): string {
  switch (item.kind) {
    case "cve":
      return `${plural(weight(item), "known CVE")} in ${item.subject} (${(item.ids ?? []).join(", ")}): ${item.reason}`
    case "jump":
      return `${plural(weight(item), "major jump")} in ${item.subject}: ${item.reason}`
    case "peer":
      return item.peer ? `Peer conflict in ${item.subject} (${item.peer.name} ${item.peer.range}, project ${item.peer.projectVersion}): ${item.reason}` : `Peer conflict in ${item.subject}: ${item.reason}`
    case "missing":
      return `${item.subject} not in the archive: ${item.reason}`
    case "signal":
      return `${plural(weight(item), "signal")} in ${item.subject} (${signalFacts(item, ecosystem)}): ${item.reason}`
    case "pin":
      return item.from ? `${item.subject} pinned instead of ${item.from}: ${item.reason}` : `${item.subject} pinned: ${item.reason}`
    case "yanked":
      return `Yanked release ${item.subject}: ${item.reason}`
  }
}

const HEADER = [
  "Crossing", "Report", "Ecosystem", "Packages", "Importer", "Result", "Created", "Time zone",
  ...SEVERITIES.flatMap((s) => [`${s[0].toUpperCase()}${s.slice(1)} before`, `${s[0].toUpperCase()}${s.slice(1)} after`]),
  "Carried with a reason",
]

/**
 * The month's audit as a CSV file, with the figures the screen shows: a header, one row per import, then the month's total.
 * UTF-8 with a byte order mark, so a spreadsheet reads accents; lines end in CRLF.
 */
export function auditCsv(input: { instance: string; month: string; audit: Audit; origin: string; timeZone: string }): { name: string; text: string } {
  const { audit, origin, timeZone } = input
  const rows: (string | number)[][] = [HEADER]
  for (const row of audit.imports) {
    const result = resultOf(row)
    const figures = row.review.figures
    const vectors = SEVERITIES.flatMap((_, i): (string | number)[] => {
      if (!figures) return [noFigures(row), noFigures(row)]
      return [figures.cvesBefore[i] ?? 0, figures.cvesAfter ? (figures.cvesAfter[i] ?? 0) : "not checked together"]
    })
    const listed = row.review.state === "kept" && row.review.carried?.length ? [...row.review.carried.map((item) => itemLine(item, row.ecosystem)), ...(row.review.carriedMore ? [`and ${COUNT.format(row.review.carriedMore)} more, listed on the report`] : [])] : [carriedWords(row)]
    const items = [...listed, ...(signalsNotChecked(row) ? ["Signals not checked"] : [])].join("\n")
    rows.push([
      crossingName(row, audit.imports), reportAddress(origin, row.importer, row.id), row.ecosystem, row.packages.total, row.importer,
      result.missing ? `${result.label}, ${COUNT.format(result.missing)} not in Nexus` : result.label,
      rfc3339(row.createdAt, timeZone), timeZone, ...vectors, items,
    ])
  }
  const t = monthTotals(audit.imports)
  rows.push([
    `${monthName(input.month)} total`, "", "", t.packages, t.people, footing(t, audit.more, audit.damaged), "", timeZone,
    ...SEVERITIES.flatMap((_, i) => [t.before[i], t.after[i]]), [wordsText(t.carried), ...(t.unchecked > 0 ? [`${plural(t.unchecked, "import")} not checked`] : [])].join("\n"),
  ])
  const instance = input.instance.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "instance"
  return { name: `${instance}-audit-${input.month}.csv`, text: `\uFEFF${rows.map((r) => r.map(csvCell).join(",")).join("\r\n")}\r\n` }
}
