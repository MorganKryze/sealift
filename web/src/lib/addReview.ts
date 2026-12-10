import type { AnalysisResult, ExportRequest, ReasonNeed, ReviewCheck } from "@/api/projects"
import type { components } from "@/api/schema"

export type AddedPackage = components["schemas"]["AddedPackage"]
export type PeerConflict = components["schemas"]["PeerConflict"]
type Cve = AddedPackage["cves"][number]
type Reason = NonNullable<ExportRequest["reasons"]>[number]
type Signed = ReviewCheck["signed"]

/** The needs one reason answers: the check's needs of one kind and one set of dependencies. */
export type NeedGroup = { key: string; kind: string; dependencies: string[]; needs: ReasonNeed[]; covered: boolean }

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
const RULE = /^review\.\w+ is refuse: /

/** The name of a "name@version" key; a scoped name keeps its leading @. */
export function nameOf(key: string | undefined): string {
  if (!key) return ""
  const at = key.lastIndexOf("@")
  return at > 0 ? key.slice(0, at) : key
}

export function andList(items: string[]): string {
  return items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`
}

/** The vector of a list of CVEs, critical to unknown. */
export function vectorOf(cves: Cve[]): number[] {
  const vector = [0, 0, 0, 0, 0]
  for (const cve of cves) {
    const at = SEVERITIES.indexOf(cve.severity.toUpperCase())
    vector[at < 0 ? 4 : at]++
  }
  return vector
}

/**
 * A peer conflict's fact: the release the lookup found that accepts the
 * project's version, or that none does.
 */
export function peerFact(peer: { dependency: string; peer: string; projectVersion: string; accepting?: string }): string {
  return peer.accepting
    ? `${peer.dependency} ${peer.accepting} accepts ${peer.peer} ${peer.projectVersion}.`
    : `No ${peer.dependency} release accepts ${peer.peer} ${peer.projectVersion}.`
}

/** Where a reason's text lives in useReasons: one per kind and dependencies, as one reason covers them. */
export function needKey(need: { kind: string; dependencies: string[] }): string {
  return `${need.kind}:${need.dependencies.join(",")}`
}

/** The check's needs, one group per reason that answers them, in the order the check lists them. */
export function needGroups(needs: ReasonNeed[]): NeedGroup[] {
  const groups: NeedGroup[] = []
  for (const need of needs) {
    const key = needKey(need)
    const group = groups.find((g) => g.key === key)
    if (group) {
      group.needs.push(need)
      group.covered &&= need.covered
    } else groups.push({ key, kind: need.kind, dependencies: need.dependencies, needs: [need], covered: need.covered })
  }
  return groups
}

/** The reasons a request carries: the recorded text, trimmed, for each need the check listed, once per reason. */
export function reasonsFor(needs: ReasonNeed[], reasons: Record<string, string>): Reason[] {
  return needGroups(needs).flatMap((g) => {
    const text = (reasons[g.key] ?? "").trim()
    return text === "" ? [] : [{ kind: g.kind as Reason["kind"], dependencies: g.dependencies, text }]
  })
}

/** The export's selection: each named package and move the analysis took, at its version, less the removed ones. */
export function addSelection(result: AnalysisResult, removed: ReadonlySet<string>): Record<string, string[]> {
  const selection: Record<string, string[]> = {}
  for (const p of result.add?.packages ?? []) {
    if (!p.via && !removed.has(p.name) && result.dependencies.some((d) => d.name === p.name)) selection[p.name] = [p.version]
  }
  for (const d of result.dependencies) {
    const version = d.candidates[0]?.version
    if (d.current !== "" && version && !removed.has(d.name) && !(d.name in selection)) selection[d.name] = [version]
  }
  return selection
}

/** The packages an add would seal that an export's selection left out, so Review opens on what it asked for. */
export function askedRemoved(result: AnalysisResult, selection: Record<string, string[]>): Set<string> {
  return new Set(Object.keys(addSelection(result, new Set())).filter((name) => !(name in selection)))
}

function readOf(result: AnalysisResult, name: string, version: string, via?: string): AddedPackage {
  const read = result.add?.packages.find((p) => p.name === name && p.version === version)
  const base = read ?? { name, version, published: undefined, publisher: { state: "not-available" as const }, cves: [] }
  const out: AddedPackage = { ...base, name, version }
  if (via) out.via = via
  else delete out.via
  return out
}

/** The packages the check signs by name, with what the analysis read of them. */
export function namedOf(result: AnalysisResult, signed: Signed): AddedPackage[] {
  return signed.added.filter((s) => !s.via).map((s) => readOf(result, s.name, s.version))
}

/** The packages the check signs under each via, with what the analysis read of them. */
export function hiddenBy(result: AnalysisResult, signed: Signed): Record<string, AddedPackage[]> {
  const out: Record<string, AddedPackage[]> = {}
  for (const s of signed.added) {
    if (s.via) (out[s.via] ??= []).push(readOf(result, s.name, s.version, s.via))
  }
  return out
}

/**
 * The known CVEs after the add: the analysis's figure less the CVEs of each
 * added package the check no longer signs, with no new scan. Before the
 * check answers, the analysis's figure.
 */
export function addAfter(result: AnalysisResult, signed: Signed | undefined): number[] {
  const packages = result.add?.packages ?? []
  const base = result.after ?? packages.map((p) => vectorOf(p.cves)).reduce((sum, v) => sum.map((n, i) => n + v[i]), [...result.before])
  const out = [...base]
  for (const p of packages) {
    if (!signed || signed.added.some((s) => s.name === p.name && s.version === p.version)) continue
    vectorOf(p.cves).forEach((n, i) => (out[i] = Math.max(0, out[i] - n)))
  }
  return out
}

/** The CVE records behind the ids a need names, read from the analysis. */
export function cvesOf(result: AnalysisResult, ids: string[]): Cve[] {
  const all = [...(result.add?.packages ?? []).flatMap((p) => p.cves), ...result.dependencies.flatMap((d) => [...d.cves, ...d.candidates.flatMap((c) => c.cves)])]
  return ids.map((id) => all.find((c) => c.id === id) ?? { id, severity: "UNKNOWN" })
}

/** A refusal as the page shows it: the export's words without the rule that refuses. */
export function refusalWords(refusal: string): string {
  // The fact starts with a package name, so its case stays as the registry writes it.
  const fact = refusal.replace(RULE, "")
  return /[.!?]$/.test(fact) ? fact : `${fact}.`
}

/** The packages a refusal names among names, matched word for word. */
export function refusedNames(refusal: string, names: string[]): string[] {
  const words = new Set(refusal.replace(RULE, "").split(/[\s,]+/))
  return names.filter((n) => words.has(n))
}

/**
 * What keeps Seal closed, in words, or undefined once the check is ready. A
 * pip add cannot remove a package on Review, so its refusal points to Check.
 */
export function sealWaitsFor(check: ReviewCheck | undefined, named: string[], pip = false): string | undefined {
  if (!check) return "Opens once the check answers."
  if (check.ready) return undefined
  if (check.signed.added.length === 0) return "Opens once the add holds a package."
  if (check.refusals.length > 0) {
    const out = [...new Set(check.refusals.flatMap((r) => refusedNames(r, named)))]
    if (out.length === 0) return "Opens once nothing is refused."
    if (pip) return `Take ${andList(out)} out at Check.`
    return `Opens once ${andList(out)} ${out.length === 1 ? "is" : "are"} out of the add.`
  }
  const waiting = [...new Set(check.needs.filter((n) => !n.covered).flatMap((n) => n.dependencies))]
  if (waiting.length > 0) return `Opens once ${andList(waiting)} ${waiting.length === 1 ? "has" : "have"} a reason.`
  if (check.reasonProblems.length > 0) return "Opens once each reason reads right."
  return "Opens once the check is ready."
}
