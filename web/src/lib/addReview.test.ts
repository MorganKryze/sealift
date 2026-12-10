import { describe, expect, it } from "vitest"

import type { AnalysisResult, ReasonNeed, ReviewCheck } from "@/api/projects"
import { addAfter, addSelection, askedRemoved, hiddenBy, needGroups, reasonsFor, refusalWords, refusedNames, sealWaitsFor, type AddedPackage } from "@/lib/addReview"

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
const QUILL = cve("GHSA-4943-9vgg-gr5r", "MEDIUM", "quill@1.3.7")

function result(): AnalysisResult {
  return {
    target: { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "12.3.4" },
    before: [0, 1, 1, 0, 0],
    after: [0, 3, 2, 0, 0],
    warnings: [],
    dependencies: [dependency("xlsx", "0.18.5", XLSX_CVES), dependency("react-quill", "2.0.0", [QUILL]), dependency("date-fns", "4.1.0")],
    add: {
      unchanged: 150,
      packages: [pkg("xlsx", "0.18.5", XLSX_CVES), pkg("react-quill", "2.0.0"), pkg("date-fns", "4.1.0"), pkg("quill", "1.3.7", [QUILL], "react-quill"), pkg("clone", "2.1.2", [], "react-quill")],
      peers: [{ dependency: "react-quill", version: "2.0.0", peer: "react", range: "^16 || ^17 || ^18", projectVersion: "19.2.0" }],
    },
  }
}

const signed = (added: ReviewCheck["signed"]["added"]): ReviewCheck["signed"] => ({ added, moves: [], peers: [] })
const peer = (p: string, covered = false): ReasonNeed => ({ kind: "peer-mismatch", dependencies: ["react-quill"], version: "2.0.0", peer: p, peerVersion: "19.2.0", covered })
const check = (part: Partial<ReviewCheck>): ReviewCheck => ({ ready: false, needs: [], refusals: [], reasonProblems: [], signed: signed([{ name: "xlsx", version: "0.18.5" }]), ...part })

describe("needGroups and reasonsFor", () => {
  it("answers two peers of one package with one reason", () => {
    expect(needGroups([peer("react"), peer("react-dom")]).map((g) => [g.key, g.needs.length])).toEqual([["peer-mismatch:react-quill", 2]])
    expect(reasonsFor([peer("react"), peer("react-dom")], { "peer-mismatch:react-quill": " pinned " })).toEqual([{ kind: "peer-mismatch", dependencies: ["react-quill"], text: "pinned" }])
  })

  it("sends no reason for a need the check did not list, nor an empty one", () => {
    expect(reasonsFor([peer("react")], { "peer-mismatch:react-quill": "  ", "cve-without-fix:xlsx": "kept" })).toEqual([])
  })
})

describe("addSelection", () => {
  it("selects each named package at its version, less the removed ones", () => {
    expect(addSelection(result(), new Set(["xlsx"]))).toEqual({ "react-quill": ["2.0.0"], "date-fns": ["4.1.0"] })
  })
})

describe("askedRemoved", () => {
  it("names the packages an export's selection left out of the add, so the same selection goes out again", () => {
    const removed = askedRemoved(result(), { "date-fns": ["4.1.0"] })
    expect([...removed].sort()).toEqual(["react-quill", "xlsx"])
    expect(addSelection(result(), removed)).toEqual({ "date-fns": ["4.1.0"] })
  })
})

describe("hiddenBy and addAfter", () => {
  it("puts each hidden package under the via the check gives", () => {
    const by = hiddenBy(result(), signed([{ name: "quill", version: "1.3.7", via: "date-fns" }]))
    expect(Object.keys(by)).toEqual(["date-fns"])
    expect(by["date-fns"][0].cves).toEqual([QUILL])
  })

  it("takes out the CVEs of each package the check no longer signs", () => {
    const all = result().add!.packages.map((p) => ({ name: p.name, version: p.version }))
    expect(addAfter(result(), signed(all))).toEqual([0, 3, 2, 0, 0])
    expect(addAfter(result(), signed(all.filter((p) => p.name !== "xlsx")))).toEqual([0, 1, 2, 0, 0])
  })
})

describe("refusals", () => {
  it("words a refusal without its rule and names the packages it holds", () => {
    const r = "review.cveWithoutFix is refuse: xlsx 0.18.5 keeps CVE-1, which no version fixes, and cannot cross"
    expect(refusalWords(r)).toBe("xlsx 0.18.5 keeps CVE-1, which no version fixes, and cannot cross.")
    expect(refusedNames(r, ["xlsx", "date-fns", "x"])).toEqual(["xlsx"])
  })
})

describe("sealWaitsFor", () => {
  it("waits for the check, then for each refusal, then for each reason", () => {
    expect(sealWaitsFor(undefined, [])).toBe("Opens once the check answers.")
    expect(sealWaitsFor(check({ refusals: ["review.peerMismatch is refuse: no xlsx release accepts react 19"] }), ["xlsx"])).toBe("Opens once xlsx is out of the add.")
    expect(sealWaitsFor(check({ refusals: ["review.peerMismatch is refuse: no xlsx release accepts react 19"] }), ["xlsx"], true)).toBe("Take xlsx out at Check.")
    expect(sealWaitsFor(check({ needs: [peer("react")] }), ["react-quill"])).toBe("Opens once react-quill has a reason.")
    expect(sealWaitsFor(check({ needs: [peer("react", true)], reasonProblems: ["x"] }), [])).toBe("Opens once each reason reads right.")
    expect(sealWaitsFor(check({ ready: true }), [])).toBeUndefined()
  })
})
