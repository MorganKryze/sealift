import { describe, expect, it } from "vitest"

import type { DependencyResult, Export } from "@/api/projects"

import type { PinRow } from "@/lib/pipReview"

import { askedChoice, askedSelection, exportSelection, latestExportAt, pickedFrom, pipSelection, sealedChoice } from "./exportSelection"

const dep = (name: string, current: string, best: string): DependencyResult =>
  ({ name, current, best, vector: [0, 0, 0, 0, 0], cves: [], candidates: [] }) as DependencyResult

describe("exportSelection", () => {
  const deps = [dep("axios", "0.21.1", "0.33.0"), dep("lodash", "4.17.20", "4.18.1"), dep("left-pad", "1.3.0", "")]

  it("takes sealift's proposal when nothing was stored, as in another browser or after a reload", () => {
    expect(exportSelection(deps, {})).toEqual({ axios: ["0.33.0"], lodash: ["4.18.1"] })
  })

  it("applies the user's picks over the proposal, and drops a dependency kept at its current version", () => {
    expect(exportSelection(deps, { axios: ["1.6.0"], lodash: [] })).toEqual({ axios: ["1.6.0"] })
  })
})

describe("pipSelection", () => {
  const row = (name: string, from: string, to: string): PinRow => ({ name, places: [], from, to, fixed: [0, 0, 0, 0, 0], left: [0, 0, 0, 0, 0] })

  it("sends moved pins only", () => {
    // django moves as proposed, idna stays, requests is the developer's own pick.
    const rows = [row("django", "4.2.11", "4.2.16"), row("idna", "3.7", "3.7"), row("jinja2", "3.0.3", "3.1.6"), row("requests", "2.26.0", "2.26.0")]
    expect(pipSelection(rows, { requests: "2.32.4" })).toEqual({ django: ["4.2.16"], jinja2: ["3.1.6"], requests: ["2.32.4"] })
    expect(pipSelection(rows, {})).toEqual({ django: ["4.2.16"], jinja2: ["3.1.6"] })
  })

  it("names a pick taken back to its pinned version", () => {
    // jinja2's proposal moves it, so leaving it out would move it; orjson's row went to the reasons block.
    const rows = [row("django", "4.2.11", "4.2.16"), row("jinja2", "3.0.3", "3.1.6")]
    expect(pipSelection(rows, { jinja2: "3.0.3", orjson: "3.9.10" })).toEqual({ django: ["4.2.16"], jinja2: ["3.0.3"], orjson: ["3.9.10"] })
  })
})

describe("sealedChoice", () => {
  const pins = [
    { name: "requests", version: "2.28.1", proposed: "2.33.0" },
    { name: "idna", version: "3.4", proposed: "3.15" },
    { name: "jinja2", version: "3.1.2" },
  ]
  const sealed = (moves: { name: string; from: string; to: string }[]): Export => ({
    id: "e1",
    projectId: "p",
    analysisId: "a",
    state: "done",
    createdAt: "2026-12-05T14:41:32Z",
    requirements: { files: [{ name: "requirements.txt", sha256: "0", pins: moves.map((m, i) => ({ ...m, line: i + 1, before: [], after: [] })) }], unchanged: 0, inArchive: true, readAt: "2026-12-05T14:41:00Z" },
  })

  it("reads the picks a sealed export made off the proposal", () => {
    const choice = sealedChoice(pins, sealed([{ name: "requests", from: "2.28.1", to: "2.32.4" }, { name: "jinja2", from: "3.1.2", to: "3.1.6" }]))
    expect(choice).toEqual({ requests: "2.32.4", idna: "3.4", jinja2: "3.1.6" })
  })

  it("reads nothing from an export that sealed the proposal", () => {
    expect(sealedChoice(pins, sealed([{ name: "requests", from: "2.28.1", to: "2.33.0" }, { name: "idna", from: "3.4", to: "3.15" }]))).toEqual({})
  })

  it("reads nothing from an export with no rewritten files or not done", () => {
    expect(sealedChoice(pins, { ...sealed([]), requirements: undefined })).toEqual({})
    expect(sealedChoice(pins, { ...sealed([{ name: "requests", from: "2.28.1", to: "2.32.4" }]), state: "failed" })).toEqual({})
    expect(sealedChoice(pins, undefined)).toEqual({})
  })
})

describe("askedSelection", () => {
  const record = (id: string, state: Export["state"], createdAt: string, selection?: Record<string, string[]>): Export => ({ id, projectId: "p", analysisId: "a", state, createdAt, ...(selection ? { selection } : {}) })

  it("reads the selection the latest export of the analysis was asked for, and when, once it stopped short of an archive", () => {
    const exports = [record("e1", "done", "2026-12-05T10:00:00Z"), record("e2", "cancelled", "2026-12-05T11:00:00Z", { lodash: ["4.17.21"] })]
    expect(askedSelection(exports, "a")).toEqual({ createdAt: "2026-12-05T11:00:00Z", selection: { lodash: ["4.17.21"] } })
    expect(askedSelection([record("e3", "failed", "2026-12-05T12:00:00Z", {})], "a")).toEqual({ createdAt: "2026-12-05T12:00:00Z", selection: {} })
  })

  it("reads the selection of an export the server's restart interrupted", () => {
    expect(askedSelection([record("e4", "interrupted", "2026-12-05T11:00:00Z", { lodash: ["4.17.21"] })], "a")).toEqual({ createdAt: "2026-12-05T11:00:00Z", selection: { lodash: ["4.17.21"] } })
  })

  it("reads none after a done export, from a record that names none, or for another analysis", () => {
    expect(askedSelection([record("e2", "cancelled", "2026-12-05T11:00:00Z", { lodash: ["4.17.21"] }), record("e3", "done", "2026-12-05T12:00:00Z")], "a")).toBeUndefined()
    expect(askedSelection([record("e2", "cancelled", "2026-12-05T11:00:00Z")], "a")).toBeUndefined()
    expect(askedSelection([record("e2", "cancelled", "2026-12-05T11:00:00Z", { lodash: ["4.17.21"] })], "b")).toBeUndefined()
    expect(askedSelection(undefined, "a")).toBeUndefined()
  })
})

describe("latestExportAt", () => {
  const record = (id: string, state: Export["state"], createdAt: string, analysisId = "a"): Export => ({ id, projectId: "p", analysisId, state, createdAt })

  it("reads when the latest export of the analysis was asked for, whatever its state", () => {
    const exports = [record("e1", "cancelled", "2026-12-05T10:00:00Z"), record("e2", "queued", "2026-12-05T11:00:00Z"), record("e3", "done", "2026-12-05T12:00:00Z", "b")]
    expect(latestExportAt(exports, "a")).toBe("2026-12-05T11:00:00Z")
  })

  it("reads none for an analysis with no export", () => {
    expect(latestExportAt([record("e3", "done", "2026-12-05T12:00:00Z", "b")], "a")).toBeUndefined()
    expect(latestExportAt(undefined, "a")).toBeUndefined()
  })
})

describe("pickedFrom", () => {
  const deps = [dep("axios", "0.21.1", "0.33.0"), dep("lodash", "4.17.20", "4.18.1"), dep("left-pad", "1.3.0", "")]

  it("keeps at its current version each dependency the selection leaves out, so the same selection goes out again", () => {
    const picked = pickedFrom(deps, { axios: ["1.6.0"] })
    expect(picked).toEqual({ axios: ["1.6.0"], lodash: [], "left-pad": [] })
    expect(exportSelection(deps, picked)).toEqual({ axios: ["1.6.0"] })
  })
})

describe("askedChoice", () => {
  const pins = [
    { name: "requests", version: "2.28.1", proposed: "2.33.0" },
    { name: "idna", version: "3.4", proposed: "3.15" },
    { name: "jinja2", version: "3.1.2" },
  ]

  it("reads the picks off the proposal a pip selection holds", () => {
    expect(askedChoice(pins, { requests: ["2.32.4"], idna: ["3.15"], jinja2: ["3.1.2"] })).toEqual({ requests: "2.32.4" })
    expect(askedChoice(pins, { requests: ["2.28.1"], idna: ["3.15"] })).toEqual({ requests: "2.28.1" })
  })

  it("reads nothing from the proposal or an empty selection", () => {
    expect(askedChoice(pins, { requests: ["2.33.0"], idna: ["3.15"] })).toEqual({})
    expect(askedChoice(pins, {})).toEqual({})
  })
})
