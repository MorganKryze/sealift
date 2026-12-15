import { afterEach, describe, expect, it, vi } from "vitest"

import { getSelection, queueAnalysis, resolveSelection, setPipPython } from "./projects"

afterEach(() => vi.restoreAllMocks())

function sent() {
  const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({ id: "20261202T090000Z" }), { status: 202, headers: { "Content-Type": "application/json" } }))
  return () => fetch.mock.calls[0]
}

describe("queueAnalysis", () => {
  it("sends the left-out names with a retry", async () => {
    const call = sent()
    await queueAnalysis("p1", "a1", ["xlsx"])
    expect(call()[0]).toContain("/projects/p1/analyses?retry=a1")
    expect(JSON.parse(String(call()[1]?.body))).toEqual({ without: ["xlsx"] })
  })

  it.each([
    ["an empty list", []],
    ["no list", undefined],
  ])("sends no body with %s", async (_, without) => {
    const call = sent()
    await queueAnalysis("p1", "a1", without)
    expect(call()[1]?.body).toBeUndefined()
  })

  it("sends the pins with the retried analysis", async () => {
    const call = sent()
    await queueAnalysis("p1", "a1", undefined, [{ name: "tar-fs", version: "2.1.3", reason: "Held until tarfs-maint is confirmed" }])
    expect(call()[0]).toContain("/projects/p1/analyses?retry=a1")
    expect(JSON.parse(String(call()[1]?.body))).toEqual({ pins: [{ name: "tar-fs", version: "2.1.3", reason: "Held until tarfs-maint is confirmed" }] })
  })
})

describe("a chosen set", () => {
  it("posts the moved pins and reads the kept set", async () => {
    const kept = { key: "ab12", selection: { jinja2: "3.1.5" }, state: "running", started: "2026-12-05T10:00:00Z" }
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response(JSON.stringify(kept), { status: 202, headers: { "Content-Type": "application/json" } }))
    expect(await resolveSelection("p1", "a1", { jinja2: "3.1.5" })).toEqual(kept)
    expect(fetch.mock.calls[0][0]).toContain("/projects/p1/analyses/a1/selections")
    expect(fetch.mock.calls[0][1]?.method).toBe("POST")
    expect(JSON.parse(String(fetch.mock.calls[0][1]?.body))).toEqual({ selection: { jinja2: "3.1.5" } })
    expect(await getSelection("p1", "a1", "ab12")).toEqual(kept)
    expect(fetch.mock.calls[1][0]).toContain("/projects/p1/analyses/a1/selections/ab12")
    expect(fetch.mock.calls[1][1]?.method ?? "GET").toBe("GET")
  })
})

describe("setPipPython", () => {
  it("sends the Python the page read beside the new one", async () => {
    const call = sent()
    await setPipPython("p1", "3.11.2", "3.11.5")
    expect(call()[0]).toBe("/api/projects/p1/pip-target")
    expect(JSON.parse(String(call()[1]?.body))).toEqual({ python: "3.11.5", current: "3.11.2" })
  })
})
