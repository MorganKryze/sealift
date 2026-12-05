import { describe, expect, it } from "vitest"

import { dayWords, isoDay, kindWords, orderSignalled, sourceWords, suites, type SignalKind } from "./signals"

const sig = (...kinds: SignalKind[]) => kinds.map((kind) => ({ kind }))

describe("orderSignalled", () => {
  it("orders by signal count, then kind, then the newest", () => {
    // The fixture of the server's own ordering test, so both sides keep one order.
    const rows = [
      { name: "e", version: "1.0.0", published: "2026-01-01T00:00:00Z", signals: sig("install-script") },
      { name: "d", version: "1.0.0", published: "2026-02-01T00:00:00Z", signals: sig("new-package") },
      { name: "c", version: "1.0.0", published: "2026-01-01T00:00:00Z", signals: sig("new-package") },
      { name: "b", version: "1.0.0", published: "2026-01-01T00:00:00Z", signals: sig("look-alike", "new-package") },
      { name: "a", version: "1.0.0", published: "2026-01-01T00:00:00Z", signals: sig("install-script") },
      { name: "f", version: "1.0.0", published: "2025-01-01T00:00:00Z", signals: sig("new-publisher") },
    ]
    expect(orderSignalled(rows).map((row) => row.name)).toEqual(["b", "f", "d", "c", "a", "e"])
    expect(rows.map((row) => row.name)).toEqual(["e", "d", "c", "b", "a", "f"])
  })

  it("puts a row with no publication date after the dated ones, then orders by name and version", () => {
    const rows = [
      { name: "b", version: "2.0.0", signals: sig("new-package") },
      { name: "b", version: "1.0.0", signals: sig("new-package") },
      { name: "a", version: "1.0.0", published: "2026-01-01T00:00:00Z", signals: sig("new-package") },
    ]
    expect(orderSignalled(rows).map((row) => `${row.name}@${row.version}`)).toEqual(["a@1.0.0", "b@1.0.0", "b@2.0.0"])
  })
})

describe("suites", () => {
  const rows = [
    { name: "a", signals: sig("new-publisher", "provenance-gone", "install-script") },
    { name: "b", signals: sig("look-alike", "new-package") },
    { name: "c", signals: sig("new-package") },
    { name: "d", signals: sig("install-script") },
    { name: "e", signals: [] },
  ]

  it("labels suites by what they count", () => {
    expect(suites(rows).map((s) => [s.label, s.rows.map((row) => row.name)])).toEqual([
      ["1 package with 3 signals", ["a"]],
      ["1 package with 2 signals", ["b"]],
      ["2 packages with 1 signal", ["c", "d"]],
    ])
    expect(suites(rows, true).map((s) => [s.label, s.rows.map((row) => row.name)])).toEqual([
      ["2 packages with 2 signals or more", ["a", "b"]],
      ["2 packages with 1 signal", ["c", "d"]],
    ])
    expect(suites(rows.slice(2), true).map((s) => s.label)).toEqual(["2 packages with 1 signal"])
    expect(suites([{ name: "e", signals: [] }])).toEqual([])
  })
})

describe("kindWords", () => {
  it("names each kind as the screens do", () => {
    expect((["new-publisher", "provenance-gone", "look-alike", "new-package", "install-script"] as SignalKind[]).map(kindWords)).toEqual([
      "New publisher",
      "Provenance gone",
      "Look-alike name",
      "New package",
      "Install script",
    ])
  })
})

describe("isoDay", () => {
  it("writes a UTC day as it is, an instant as its UTC day, and anything else as given", () => {
    expect(isoDay("2026-11-20")).toBe("2026-11-20")
    expect(isoDay("2026-11-26T03:00:00Z")).toBe("2026-11-26")
    expect(isoDay("2026-11-25T23:30:00-08:00")).toBe("2026-11-26")
    expect(isoDay("not a date")).toBe("not a date")
  })
})

describe("sourceWords", () => {
  it("words the default hosts and keeps any other", () => {
    const now = new Date("2026-12-03T12:00:00Z")
    expect(sourceWords({ kind: "registry", host: "registry.npmjs.org" })).toBe("npm registry")
    expect(sourceWords({ kind: "registry", host: "pypi.org" })).toBe("PyPI")
    expect(sourceWords({ kind: "registry", host: "nexus.corp.example:8443" })).toBe("nexus.corp.example:8443")
    expect(sourceWords({ kind: "popular", list: "2026-11-30 sha256:0a1b" }, "npm", (d) => dayWords(d, now))).toBe("npm downloads, 30 Nov")
    expect(sourceWords({ kind: "popular", list: "2025-11-30 sha256:0a1b" }, "pip", (d) => dayWords(d, now))).toBe("PyPI downloads, 30 Nov 2025")
    expect(sourceWords({ kind: "project", project: "web-portal", crossing: "2026-11-20" }, "npm", (d) => dayWords(d, now))).toBe("web-portal, 20 Nov")
    expect(sourceWords({ kind: "project", project: "web-portal" })).toBe("web-portal")
  })
})
