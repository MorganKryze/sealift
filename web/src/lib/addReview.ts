import type { AnalysisResult } from "@/api/projects"
import type { components } from "@/api/schema"
import { reasonKey, reasonProblem, type NeededReason } from "@/lib/requiredReasons"

export type AddedPackage = components["schemas"]["AddedPackage"]
export type ReviewPolicy = components["schemas"]["ReviewPolicy"]
export type PeerConflict = components["schemas"]["PeerConflict"]
type Cve = AddedPackage["cves"][number]

/** What Review shows of an add once the developer's removals are taken out. */
export type AddGroups = {
  needs: NeededReason[]
  refused: { name: string; fact: string }[]
  added: AddedPackage[]
  hiddenBy: Record<string, AddedPackage[]>
  unchanged: number
}

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
const WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]

const withoutFix = (cve: Cve) => (cve.fixedIn ?? "").trim() === ""

/** The name of a "name@version" key; a scoped name keeps its leading @. */
export function nameOf(key: string | undefined): string {
  if (!key) return ""
  const at = key.lastIndexOf("@")
  return at > 0 ? key.slice(0, at) : key
}

function andList(items: string[]): string {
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

const named = (result: AnalysisResult) => (result.add?.packages ?? []).filter((p) => !p.via)

/**
 * What brings packages into the set: each package the add names, then each
 * dependency it moves, with the version the analysis took.
 */
function bringers(result: AnalysisResult): { name: string; version: string }[] {
  const out = named(result).map((p) => ({ name: p.name, version: p.version }))
  for (const d of result.dependencies) {
    const version = d.candidates[0]?.version
    if (d.current !== "" && version && !out.some((b) => b.name === d.name)) out.push({ name: d.name, version })
  }
  return out
}

/**
 * The CVEs a package brings with its version and the hidden dependencies it
 * brings: a CVE on a package the project already held is the project's and
 * stays out, unless held is true, as a refusal counts what the tree ships.
 */
export function brought(result: AnalysisResult, name: string, held = false): Cve[] {
  const own = bringers(result).find((b) => b.name === name)
  if (!own) return []
  const hidden = (result.add?.packages ?? []).filter((p) => p.via === name)
  const keys = new Set([`${name}@${own.version}`, ...hidden.map((p) => `${p.name}@${p.version}`)])
  const candidate = result.dependencies.find((d) => d.name === name)?.candidates.find((c) => c.version === own.version)
  const all = [...(candidate?.cves ?? []), ...named(result).filter((p) => p.name === name).flatMap((p) => p.cves), ...hidden.flatMap((p) => p.cves)]
  const out: Cve[] = []
  for (const cve of all) {
    const key = cve.package ?? `${name}@${own.version}`
    if ((held || keys.has(key)) && !out.some((o) => o.id === cve.id && (o.package ?? "") === (cve.package ?? ""))) out.push(cve)
  }
  return out
}

/**
 * A peer conflict's fact: the release the lookup found that accepts the
 * project's version, or that none does.
 */
export function peerFact(peer: PeerConflict): string {
  return peer.accepting
    ? `${peer.dependency} ${peer.accepting} accepts ${peer.peer} ${peer.projectVersion}.`
    : `No ${peer.dependency} release accepts ${peer.peer} ${peer.projectVersion}.`
}

/** The add's groups, what it asks a reason for and what the instance refuses, with the removed packages taken out. */
export function addGroups(result: AnalysisResult, removed: ReadonlySet<string>, policy: ReviewPolicy, registry = "npm"): AddGroups {
  const needs: NeededReason[] = []
  const refused: AddGroups["refused"] = []
  for (const peer of result.add?.peers ?? []) {
    if (removed.has(peer.dependency)) continue
    if (policy.peerMismatch === "refuse") {
      refused.push({ name: peer.dependency, fact: peerFact(peer) })
      continue
    }
    // The server keys a peer-mismatch reason by package: one covers all its peers.
    const asks = `${peer.peer} ${peer.range}, and the project has ${peer.projectVersion}`
    const need = needs.find((n) => n.kind === "peer-mismatch" && n.label === peer.dependency)
    if (need) need.detail += `; ${asks}`
    else needs.push({ kind: "peer-mismatch", dependencies: [peer.dependency], label: peer.dependency, detail: `${peer.dependency} ${peer.version} asks for ${asks}` })
  }
  for (const bringer of bringers(result)) {
    if (removed.has(bringer.name)) continue
    const open = brought(result, bringer.name, policy.cveWithoutFix === "refuse").filter(withoutFix)
    if (open.length === 0) continue
    const carriers = [...new Set(open.map((cve) => nameOf(cve.package) || bringer.name))]
    const label = carriers.length === 1 ? carriers[0] : bringer.name
    const ids = [...new Set(open.map((cve) => cve.id))]
    if (policy.cveWithoutFix === "refuse") {
      const these = ids.length === 1 ? ids[0] : `these ${WORDS[ids.length] ?? ids.length.toLocaleString("en-US")}`
      refused.push({ name: bringer.name, fact: `No ${label} release on ${registry} fixes ${these}.` })
    } else {
      needs.push({ kind: "cve-without-fix", dependencies: [bringer.name], label, detail: `${label} keeps ${andList(ids)}, with no known fix` })
    }
  }

  const hiddenBy: Record<string, AddedPackage[]> = {}
  for (const p of result.add?.packages ?? []) {
    if (p.via && !removed.has(p.via)) (hiddenBy[p.via] ??= []).push(p)
  }
  return { needs, refused, added: named(result).filter((p) => !removed.has(p.name)), hiddenBy, unchanged: result.add?.unchanged ?? 0 }
}

/** The export's selection: each kept package and move at the version the analysis took. */
export function addSelection(result: AnalysisResult, removed: ReadonlySet<string>): Record<string, string[]> {
  const selection: Record<string, string[]> = {}
  for (const b of bringers(result)) {
    if (!removed.has(b.name) && result.dependencies.some((d) => d.name === b.name)) selection[b.name] = [b.version]
  }
  return selection
}

/** The known CVEs after the add: the analysis's figure less what each removed package brought, with no new scan. */
export function addAfter(result: AnalysisResult, removed: ReadonlySet<string>): number[] {
  const all = bringers(result).map((b) => vectorOf(brought(result, b.name)))
  const base = result.after ?? all.reduce((sum, v) => sum.map((n, i) => n + v[i]), [...result.before])
  const out = [...base]
  for (const b of bringers(result)) {
    if (!removed.has(b.name)) continue
    vectorOf(brought(result, b.name)).forEach((n, i) => (out[i] = Math.max(0, out[i] - n)))
  }
  return out
}

/**
 * What keeps Seal closed, in words, or undefined once nothing does. A pip
 * add cannot remove a package on Review, so its refusal points to Check.
 */
export function sealWaitsFor(groups: AddGroups, reasons: Record<string, string>, pip = false): string | undefined {
  if (groups.added.length === 0) return "Opens once the add holds a package."
  const out = [...new Set(groups.refused.map((r) => r.name))]
  if (out.length > 0 && pip) return `Take ${andList(out)} out at Check.`
  if (out.length > 0) return `Opens once ${andList(out)} ${out.length === 1 ? "is" : "are"} out of the add.`
  const waiting = groups.needs.filter((n) => {
    const text = reasons[reasonKey(n)] ?? ""
    return text.trim() === "" || reasonProblem(text) !== undefined
  })
  const labels = [...new Set(waiting.map((n) => n.label))]
  if (labels.length > 0) return `Opens once ${andList(labels)} ${labels.length === 1 ? "has" : "have"} a reason.`
  return undefined
}
