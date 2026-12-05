import { afterEach, describe, expect, it, vi } from "vitest"

import { queueAnalysis } from "./projects"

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
