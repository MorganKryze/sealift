import { describe, expect, it } from "vitest"

import { initials, offlineCrumbs } from "@/import/lib/places"

describe("initials", () => {
  it("takes the first letter of two parts, else the first two letters", () => {
    expect(initials("l.martin")).toBe("LM")
    expect(initials("alice")).toBe("AL")
    expect(initials("jo")).toBe("JO")
    expect(initials("anne_marie-dupont")).toBe("AM")
  })
})

describe("offlineCrumbs", () => {
  it("puts the importer's report under Imports and another reader's under Audit", () => {
    const path = "/reports/lea.martin/20261126T054100Z-a1b2c3d4"
    const report = { importer: "lea.martin", id: "20261126T054100Z-a1b2c3d4" }
    expect(offlineCrumbs(path, "web-portal · 26 Nov", { ...report, viewer: "lea.martin" })).toEqual([
      { label: "Imports", to: "/imports" },
      { label: "web-portal · 26 Nov", to: "/imports/20261126T054100Z-a1b2c3d4" },
      { label: "Report" },
    ])
    expect(offlineCrumbs(path, "web-portal · 26 Nov", { ...report, viewer: "karim.benali" })).toEqual([{ label: "Audit", to: "/audit" }, { label: "web-portal · 26 Nov" }])
    expect(offlineCrumbs(path)).toEqual([{ label: "Audit", to: "/audit" }, { label: "Report" }])
  })
})
