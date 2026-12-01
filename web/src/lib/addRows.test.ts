import { describe, expect, it } from "vitest"

import type { Lookup } from "@/api/adds"

import { addNames, blockingWords, conflictsOf, legendTotals, licenceShown, MAX_ADD_PACKAGES, missingPeersOf, otherChoiceWords, parseNames, projectsByLatestCrossing, type AddRow } from "./addRows"

const lookup = (name: string, extra: Partial<Lookup> = {}): Lookup => ({
  name,
  ecosystem: "npm",
  state: "found",
  version: "1.0.0",
  publisher: { state: "named", name: "someone" },
  licence: { state: "stated", expression: "MIT" },
  ...extra,
})
const row = (name: string, state: AddRow["state"], extra: Partial<Lookup> = {}): AddRow => ({
  key: name,
  typed: name,
  name,
  state,
  lookup: state === "looking-up" ? undefined : lookup(name, { state, ...extra }),
})
const cve = (id: string, severity: string) => ({ id, severity })
const tree = (cves: { id: string; severity: string }[], hidden = 0) => ({
  total: hidden + 1,
  hidden: Array.from({ length: hidden }, (_, i) => ({ name: `dep-${i}`, version: "1.0.0", via: "x", publisher: { state: "named" as const, name: "a" }, cves: [] })),
  cves,
  cveDatabase: "2026-12-01T06:12:00Z",
  peers: [],
  missing: [],
})

describe("the rows of an add", () => {
  it("reads name@version for npm and name==version for pip", () => {
    expect(parseNames("zod@4.1.12 @tanstack/react-query @babel/core@7.28.0", "npm")).toEqual([
      { typed: "zod@4.1.12", name: "zod", version: "4.1.12" },
      { typed: "@tanstack/react-query", name: "@tanstack/react-query" },
      { typed: "@babel/core@7.28.0", name: "@babel/core", version: "7.28.0" },
    ])
    expect(parseNames("requests==2.32.5 Charset_Normalizer", "pip")).toEqual([
      { typed: "requests==2.32.5", name: "requests", version: "2.32.5" },
      { typed: "Charset_Normalizer", name: "Charset_Normalizer" },
    ])
  })

  it("turns a paste into rows in the order given and skips a name already listed", () => {
    const first = addNames([], "zod", "npm").rows
    const { rows, notAdded } = addNames(first, "axios,\nzod  ws\naxios@1.12.2", "npm")
    expect(rows.map((r) => r.typed)).toEqual(["zod", "axios", "ws"])
    expect(rows.every((r) => r.state === "looking-up")).toBe(true)
    expect(notAdded).toBe(0)
    const pip = addNames(addNames([], "Charset_Normalizer", "pip").rows, "charset-normalizer zope.interface", "pip").rows
    expect(pip.map((r) => r.typed)).toEqual(["Charset_Normalizer", "zope.interface"])
  })

  it("adds names up to 50 and says how many were not added", () => {
    expect(MAX_ADD_PACKAGES).toBe(50)
    const names = Array.from({ length: 53 }, (_, i) => `pkg-${i}`).join(" ")
    const { rows, notAdded } = addNames(addNames([], "first", "npm").rows, names, "npm")
    expect(rows).toHaveLength(50)
    expect(rows.at(-1)?.name).toBe("pkg-48")
    expect(notAdded).toBe(4)
    expect(addNames(rows, "one-more", "npm")).toEqual({ rows, notAdded: 1 })
  })

  it("counts the rows to fix and the peers to add before Analyse", () => {
    const fixing = [row("a", "found"), row("b", "unknown"), row("c", "too-new"), row("d", "malformed")]
    expect(blockingWords(fixing, 0)).toBe("3 packages to fix first")
    expect(blockingWords([row("a", "found"), row("b", "unknown")], 0)).toBe("1 package to fix first")
    expect(blockingWords([row("a", "found")], 1)).toBe("1 peer dependency to add first")
    expect(blockingWords([row("a", "found")], 2)).toBe("2 peer dependencies to add first")
    expect(blockingWords([row("a", "looking-up")], 0)).toBe("Looking up 1 package")
    expect(blockingWords([row("a", "found"), row("b", "looking-up"), row("c", "looking-up")], 0)).toBe("Looking up 2 of 3 packages")
    expect(blockingWords([row("a", "found"), row("b", "not-available")], 0)).toBeUndefined()
  })

  it("says Add a package first on an empty list", () => {
    expect(blockingWords([], 0)).toBe("Add a package first")
  })

  it("counts only resolved rows in the legend", () => {
    const rows = [
      row("a", "found", { tree: tree([cve("CVE-1", "HIGH"), cve("CVE-2", "MEDIUM")], 3) }),
      row("b", "found", { tree: tree([cve("CVE-3", "CRITICAL")], 2) }),
      row("c", "looking-up"),
      row("d", "not-available"),
    ]
    expect(legendTotals(rows)).toEqual({ packages: 3, cves: [1, 1, 1, 0], hidden: 5 })
    expect(legendTotals([row("c", "looking-up")])).toEqual({ packages: 0, cves: [0, 0, 0, 0], hidden: 0 })
  })

  it("shows the first identifier of a licence and how many more", () => {
    expect(licenceShown("MIT")).toEqual({ first: "MIT", more: 0 })
    expect(licenceShown("BSD-3-Clause OR MIT")).toEqual({ first: "BSD-3-Clause", more: 1 })
    expect(licenceShown("(BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0)")).toEqual({ first: "BSD-3-Clause", more: 4 })
    expect(licenceShown("Apache-2.0 WITH LLVM-exception")).toEqual({ first: "Apache-2.0", more: 1 })
    expect(licenceShown("SEE LICENSE IN LICENSE.md")).toEqual({ first: "SEE LICENSE IN LICENSE.md", more: 0 })
  })
})

describe("the peers and projects of an add", () => {
  type Tree = NonNullable<Lookup["tree"]>
  const peerTree = (peers: Tree["peers"], missing: Tree["missing"] = []) => ({ total: 1, hidden: [], cves: [], cveDatabase: "2026-12-01T06:12:00Z", peers, missing })
  const conflict = (dependency: string, version: string, accepting?: string) => ({
    dependency,
    version,
    peer: "react",
    range: "^19.0.0",
    projectVersion: "18.3.1",
    ...(accepting ? { accepting } : {}),
    needed: "19.2.0",
    moves: [
      { name: "react", version: "19.2.0" },
      { name: "react-dom", version: "19.2.0" },
    ],
  })

  it("groups conflicts by peer with the packages that need it", () => {
    const rows = [
      row("@react-three/fiber", "found", { tree: peerTree([conflict("@react-three/fiber", "9.4.0", "8.18.0")]) }),
      row("zod", "found"),
      row("@react-three/drei", "found", { tree: peerTree([conflict("@react-three/drei", "10.7.6", "9.122.0")]) }),
    ]
    const conflicts = conflictsOf(rows, { react: "18.3.1", "react-dom": "18.3.1" })
    expect(conflicts).toHaveLength(1)
    expect(conflicts[0]).toMatchObject({ peer: "react", projectVersion: "18.3.1", needed: "19.2.0" })
    expect(conflicts[0].packages).toEqual([
      { name: "@react-three/fiber", newest: "9.4.0", accepting: "8.18.0" },
      { name: "@react-three/drei", newest: "10.7.6", accepting: "9.122.0" },
    ])
    expect(conflicts[0].moves).toEqual([
      { name: "react", from: "18.3.1", to: "19.2.0" },
      { name: "react-dom", from: "18.3.1", to: "19.2.0" },
    ])
  })

  it("marks a package whose conflicting version is older than its newest", () => {
    const rows = [{ ...row("use-sync-external-store", "found", { version: "1.2.2", majors: ["1.6.0"], tree: peerTree([conflict("use-sync-external-store", "1.2.2", "1.6.0")]) }), version: "1.2.2" }]
    expect(conflictsOf(rows)[0].packages).toEqual([{ name: "use-sync-external-store", newest: "1.2.2", accepting: "1.6.0", named: true }])
  })

  it("keeps a conflict once its row is looked up again at the version that accepts the project's peer", () => {
    const again: AddRow = { ...row("@react-three/fiber", "found", { version: "8.18.0" }), peers: [conflict("@react-three/fiber", "9.4.0", "8.18.0")] }
    expect(conflictsOf([again]).map((c) => c.peer)).toEqual(["react"])
  })

  it("names a missing peer once with every package that asks for it", () => {
    const three = (asker: string) => ({ peer: "three", range: ">=0.159", version: "0.180.0", askedBy: [asker] })
    const rows = [row("@react-three/fiber", "found", { tree: peerTree([], [three("@react-three/fiber")]) }), row("@react-three/drei", "found", { tree: peerTree([], [three("@react-three/drei")]) })]
    expect(missingPeersOf(rows)).toEqual([{ peer: "three", version: "0.180.0", askedBy: ["@react-three/fiber", "@react-three/drei"] }])
    expect(missingPeersOf([...rows, row("three", "found")])).toEqual([])
  })

  it("words only the other choice's consequence", () => {
    const [c] = conflictsOf([row("@react-three/fiber", "found", { tree: peerTree([conflict("@react-three/fiber", "9.4.0", "8.18.0")]) })], { react: "18.3.1", "react-dom": "18.3.1" })
    expect(otherChoiceWords(c, true)).toBe("The other choice is a major jump for react and react-dom.")
    expect(otherChoiceWords(c, false)).toBe("The other choice takes @react-three/fiber 8.18.0.")
    const [none] = conflictsOf([row("@react-three/fiber", "found", { tree: peerTree([conflict("@react-three/fiber", "9.4.0")]) })])
    expect(otherChoiceWords(none, false)).toBe("The other choice keeps @react-three/fiber 9.4.0, which asks for react ^19.0.0: Review asks a reason.")
  })

  it("orders projects by latest crossing, then id", () => {
    const summary = (id: string, createdAt?: string) => ({ id, name: id, ecosystem: "npm" as const, ...(createdAt ? { lastAnalysis: { id: "a", projectId: id, state: "done" as const, createdAt } } : {}) })
    const ordered = projectsByLatestCrossing([summary("zeta", "2026-11-20T10:00:00Z"), summary("never"), summary("beta", "2026-11-26T10:00:00Z"), summary("alpha", "2026-11-20T10:00:00Z")])
    expect(ordered.map((p) => p.id)).toEqual(["beta", "alpha", "zeta", "never"])
  })
})
