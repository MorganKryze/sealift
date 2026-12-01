import { describe, expect, it } from "vitest"

import type { AnalysisResult } from "@/api/projects"
import { addAfter, addGroups, addSelection, sealWaitsFor, type AddedPackage, type ReviewPolicy } from "@/lib/addReview"

const REASON: ReviewPolicy = { proposeOtherMajors: false, majorJump: "reason", cveWithoutFix: "reason", yanked: "reason", peerMismatch: "reason" }
const cve = (id: string, severity: string, pkg: string, fixedIn = "") => ({ id, severity, package: pkg, fixedIn })
const pkg = (name: string, version: string, cves: AddedPackage["cves"] = [], via?: string): AddedPackage => ({
  name,
  version,
  ...(via ? { via } : {}),
  published: "2022-03-24T10:00:00Z",
  publisher: { state: "named", name: "sheetjs" },
  cves,
})
const dependency = (name: string, version: string, cves: AddedPackage["cves"] = [], current = "") => ({
  name,
  current,
  vector: [0, 0, 0, 0, 0],
  cves: [],
  candidates: [{ version, vector: [0, 0, 0, 0, 0], cves, signals: [], key: true, resolved: true, leavesLine: false }],
})

const XLSX_CVES = [cve("CVE-2023-30533", "HIGH", "xlsx@0.18.5"), cve("CVE-2024-22363", "HIGH", "xlsx@0.18.5")]
const HELD = cve("CVE-2022-0001", "MEDIUM", "lodash@4.17.20")
const QUILL = cve("GHSA-4943-9vgg-gr5r", "MEDIUM", "quill@1.3.7")

function result(): AnalysisResult {
  return {
    target: { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "12.3.4" },
    before: [0, 1, 1, 0, 0],
    after: [0, 3, 2, 0, 0],
    warnings: [],
    dependencies: [dependency("xlsx", "0.18.5", [...XLSX_CVES, HELD]), dependency("react-quill", "2.0.0", [QUILL]), dependency("date-fns", "4.1.0")],
    add: {
      unchanged: 150,
      packages: [pkg("xlsx", "0.18.5", XLSX_CVES), pkg("react-quill", "2.0.0"), pkg("date-fns", "4.1.0"), pkg("quill", "1.3.7", [QUILL], "react-quill"), pkg("clone", "2.1.2", [], "react-quill")],
      peers: [{ dependency: "react-quill", version: "2.0.0", peer: "react", range: "^16 || ^17 || ^18", projectVersion: "19.2.0" }],
    },
  }
}

describe("addGroups", () => {
  it("asks reasons only for what the add brings", () => {
    const groups = addGroups(result(), new Set(), REASON)
    expect(groups.needs.map((n) => [n.kind, n.label, n.dependencies])).toEqual([
      ["peer-mismatch", "react-quill", ["react-quill"]],
      ["cve-without-fix", "xlsx", ["xlsx"]],
      ["cve-without-fix", "quill", ["react-quill"]],
    ])
    expect(groups.needs.some((n) => n.detail.includes("CVE-2022-0001"))).toBe(false)
    expect(groups.added.map((p) => p.name)).toEqual(["xlsx", "react-quill", "date-fns"])
    expect(Object.keys(groups.hiddenBy)).toEqual(["react-quill"])
    expect(groups.unchanged).toBe(150)
  })

  it("refuses under refuse with the fact and asks no reason", () => {
    const groups = addGroups(result(), new Set(), { ...REASON, cveWithoutFix: "refuse", peerMismatch: "refuse" })
    expect(groups.needs).toEqual([])
    expect(groups.refused).toEqual([
      { name: "react-quill", fact: "No react-quill release accepts react 19.2.0." },
      { name: "xlsx", fact: "No xlsx release on npm fixes these three." },
      { name: "react-quill", fact: "No quill release on npm fixes GHSA-4943-9vgg-gr5r." },
    ])
  })

  it("takes a removed package and what only it brings out of every figure", () => {
    const removed = new Set(["react-quill"])
    const groups = addGroups(result(), removed, REASON)
    expect(groups.needs.map((n) => n.label)).toEqual(["xlsx"])
    expect(groups.added.map((p) => p.name)).toEqual(["xlsx", "date-fns"])
    expect(groups.hiddenBy).toEqual({})
    expect(addAfter(result(), removed)).toEqual([0, 3, 1, 0, 0])
    expect(addAfter(result(), new Set(["xlsx", "react-quill"]))).toEqual([0, 1, 1, 0, 0])
  })
})

describe("addGroups on peers and held packages", () => {
  const twoPeers = () => {
    const r = result()
    r.add!.peers = [
      { dependency: "react-quill", version: "2.0.0", peer: "react", range: "^16 || ^17 || ^18", projectVersion: "19.2.0" },
      { dependency: "react-quill", version: "2.0.0", peer: "react-dom", range: "^16 || ^17 || ^18", projectVersion: "19.2.0", accepting: "1.3.5" },
    ]
    return r
  }

  it("asks one peer-mismatch reason per package for all its peers", () => {
    const needs = addGroups(twoPeers(), new Set(), REASON).needs.filter((n) => n.kind === "peer-mismatch")
    expect(needs.map((n) => [n.label, n.dependencies])).toEqual([["react-quill", ["react-quill"]]])
    expect(needs[0].detail).toContain("react ^16 || ^17 || ^18")
    expect(needs[0].detail).toContain("react-dom ^16 || ^17 || ^18")
  })

  it("names the release that accepts the project's version, and says none does only when none does", () => {
    const refused = addGroups(twoPeers(), new Set(), { ...REASON, peerMismatch: "refuse" }).refused.filter((r) => r.name === "react-quill" && !r.fact.includes("fixes"))
    expect(refused.map((r) => r.fact)).toEqual(["No react-quill release accepts react 19.2.0.", "react-quill 1.3.5 accepts react-dom 19.2.0."])
  })

  it("refuses on every no-fix CVE of the taken trees under refuse, held packages included", () => {
    const refuse = addGroups(result(), new Set(["react-quill"]), { ...REASON, cveWithoutFix: "refuse" })
    expect(refuse.refused).toEqual([{ name: "xlsx", fact: "No xlsx release on npm fixes these three." }])
    const reason = addGroups(result(), new Set(["react-quill"]), REASON)
    expect(reason.needs.map((n) => n.detail)).toEqual(["xlsx keeps CVE-2023-30533 and CVE-2024-22363, with no known fix"])
  })

  it("tells a pip add to take a refused package out at Check", () => {
    const refused = addGroups(result(), new Set(["react-quill"]), { ...REASON, cveWithoutFix: "refuse" }, "PyPI")
    expect(sealWaitsFor(refused, {}, true)).toBe("Take xlsx out at Check.")
  })
})

describe("addSelection", () => {
  it("selects the kept packages and moves at their versions", () => {
    const r = result()
    r.dependencies.push(dependency("react", "19.2.1", [], "19.2.0"))
    expect(addSelection(r, new Set(["date-fns"]))).toEqual({ xlsx: ["0.18.5"], "react-quill": ["2.0.0"], react: ["19.2.1"] })
  })
})

describe("sealWaitsFor", () => {
  it("says what opens Seal", () => {
    const groups = addGroups(result(), new Set(["react-quill"]), REASON)
    expect(sealWaitsFor(groups, {})).toBe("Opens once xlsx has a reason.")
    expect(sealWaitsFor(groups, { "cve-without-fix:xlsx": "Reads our own exports only" })).toBeUndefined()
    const both = addGroups(result(), new Set(["xlsx"]), REASON)
    expect(sealWaitsFor(both, {})).toBe("Opens once react-quill and quill have a reason.")
    const refused = addGroups(result(), new Set(["react-quill"]), { ...REASON, cveWithoutFix: "refuse" })
    expect(sealWaitsFor(refused, {})).toBe("Opens once xlsx is out of the add.")
    const empty = addGroups(result(), new Set(["xlsx", "react-quill", "date-fns"]), REASON)
    expect(sealWaitsFor(empty, {})).toBe("Opens once the add holds a package.")
  })
})
