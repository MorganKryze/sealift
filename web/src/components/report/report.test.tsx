import { fireEvent, render, screen, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { reportPollInterval, type ImportReport } from "@/import/api/queries"

import { Report, reportAddress } from "./report"

// Tokyo sits east of UTC, so a time near midnight in UTC falls on another local day.
vi.hoisted(() => {
  ;(globalThis as unknown as { process: { env: Record<string, string> } }).process.env.TZ = "Asia/Tokyo"
})

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] })
  vi.setSystemTime(new Date("2026-11-26T12:00:00Z"))
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

type Signed = NonNullable<ImportReport["review"]["signed"]>

const KEY = "7d3f0a9c".repeat(8)
const ARCHIVE_SHA = "fca8560d".repeat(8)
const REASON = "Dev dependency, runs at build time on our own HTML"

const update = (i: number, fixed = [0, 0, 1, 0, 0]): Signed["updates"][number] => ({ name: `package-${String(i).padStart(2, "0")}`, from: "1.0.0", to: "1.0.1", fixed, left: [0, 0, 0, 0, 0] })

function signed(over: Partial<Signed> = {}): Signed {
  return {
    updates: [update(0, [1, 0, 0, 0, 0]), update(1, [0, 3, 0, 0, 0])],
    kept: [{ name: "webpack-dev-server", version: "4.15.2", jump: "5.2.1" }],
    jumps: [],
    left: [
      { dependency: "webpack-dev-server", version: "4.15.2", id: "CVE-2025-30360", severity: "MEDIUM", package: "webpack-dev-server", fixedIn: "5.2.1" },
      { dependency: "html-minifier", version: "4.0.0", id: "CVE-2022-37620", severity: "HIGH", package: "html-minifier", fixedIn: "", reason: REASON },
    ],
    unchanged: 131,
    yanked: [],
    ...over,
  }
}

function report(over: Partial<ImportReport> = {}): ImportReport {
  return {
    id: "20261126T054100Z-a1b2c3d4", importer: "lea.martin", createdAt: "2026-11-26T05:30:00Z", outcome: "complete", endedAt: "2026-11-26T05:41:00Z",
    ecosystem: "npm", folder: "2026-11-25-web-portal/", file: "web-portal-2026-11-25.tar.gz", repository: "npm-internal",
    packages: { inNexus: 1284, total: 1284 }, missing: [],
    crossing: { project: "web-portal", sealedAt: "2026-11-25T08:00:00Z", packages: 1284 },
    sealedBy: "0.9.0", importedBy: "0.9.0",
    archive: { size: 101_187_584, sha256: ARCHIVE_SHA, receivedSha256: ARCHIVE_SHA },
    checks: { signature: "passed", archive: "passed", packages: "passed", publicKeySha256: KEY },
    review: {
      state: "kept", cveDatabase: "2026-11-24",
      figures: { updated: 17, cvesBefore: [1, 10, 11, 3, 0], cvesAfter: [0, 1, 1, 0, 0], carried: 1, jumps: 0 },
      signed: signed(),
    },
    ...over,
  }
}

const text = (el: Element | null) => (el?.textContent ?? "").replace(/\s+/g, " ").trim()
const block = (name: RegExp | string) => screen.getByRole("region", { name })

describe("Report", () => {
  it("shows the report of another user's import", () => {
    render(<Report report={report()} viewer="karim.benali" />)
    expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument()
    expect(text(screen.getByText(/^Imported /))).toContain("by lea.martin")
    expect(screen.queryByText(/karim\.benali/)).toBeNull()
  })

  it("heads the report with the crossing, else the file name in mono", () => {
    const { unmount } = render(<Report report={report()} />)
    expect(screen.getByRole("heading", { level: 1, name: "web-portal · 26 Nov" })).toBeInTheDocument()
    unmount()
    render(<Report report={report({ crossing: undefined })} />)
    const title = screen.getByRole("heading", { level: 1, name: "web-portal-2026-11-25.tar.gz" })
    expect(title.querySelector(".font-mono") ?? title).toHaveClass("font-mono")
  })

  it("says Imported for a complete import and Started otherwise", () => {
    const { unmount } = render(<Report report={report()} />)
    expect(text(screen.getByText(/^Imported /))).toBe("Imported today at 14:41 by lea.martin")
    unmount()
    render(<Report report={report({ outcome: "running", endedAt: undefined, createdAt: "2026-11-25T07:02:00Z" })} />)
    expect(text(screen.getByText(/^Started /))).toBe("Started yesterday at 16:02 by lea.martin")
    expect(screen.queryByText(/^Imported /)).toBeNull()
  })

  it("copies the report's address and announces Copied", async () => {
    const writeText = vi.fn(async () => {})
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } })
    render(<Report report={report()} />)
    fireEvent.click(screen.getByRole("button", { name: "Copy link" }))
    const said = await screen.findByText("Copied")
    expect(said.closest("[aria-live=polite]")).not.toBeNull()
    expect(writeText).toHaveBeenCalledWith(`${location.origin}/reports/lea.martin/20261126T054100Z-a1b2c3d4`)
    expect(reportAddress("https://import.example", "a b/c", "x?y")).toBe("https://import.example/reports/a%20b%2Fc/x%3Fy")
  })

  it("opens Result with the packages in Nexus and the repository", () => {
    render(<Report report={report()} />)
    const result = block("Result")
    const band = result.querySelector("[data-band]")
    expect(text(band)).toBe("1,284 packages in Nexus · npm-internal")
  })

  it("shows the known CVEs before and after by severity with each change", () => {
    const { unmount } = render(<Report report={report()} />)
    const table = within(block("Result")).getAllByRole("table")[0]
    const heads = within(table).getAllByRole("columnheader").map(text)
    expect(heads).toEqual(["Known CVEs", "critical", "high", "medium", "low", "Major jumps"])
    const cells = within(table).getAllByRole("cell").map(text)
    expect(cells).toEqual(["25 to 2 −23", "1 to 0 −1", "10 to 1 −9", "11 to 1 −10", "3 to 0 −3", "0"])
    unmount()
    const figures = { updated: 1, cvesBefore: [0, 0, 0, 0, 2], cvesAfter: [0, 0, 0, 0, 3], carried: 0, jumps: 4 }
    render(<Report report={report({ review: { ...report().review, figures } })} />)
    const withUnknown = within(block("Result")).getAllByRole("table")[0]
    expect(within(withUnknown).getAllByRole("columnheader").map(text)).toContain("unknown")
    expect(within(withUnknown).getAllByRole("cell").map(text)).toEqual(["2 to 3 +1", "0 to 0 0", "0 to 0 0", "0 to 0 0", "0 to 0 0", "2 to 3 +1", "4"])
  })

  it("shows the before counts and not checked together without an after count", () => {
    const figures = { updated: 17, cvesBefore: [1, 10, 11, 3, 0], carried: 1, jumps: 0 }
    render(<Report report={report({ review: { ...report().review, figures } })} />)
    const cells = within(within(block("Result")).getAllByRole("table")[0]).getAllByRole("cell").map(text)
    expect(cells).toEqual(["25 not checked together", "1", "10", "11", "3", "0"])
  })

  it("turns the band green only when every package is in Nexus", () => {
    const { unmount } = render(<Report report={report()} />)
    expect(block("Result").querySelector("[data-band]")).toHaveClass("tinted-ok")
    unmount()
    render(<Report report={report({ packages: { inNexus: 1283, total: 1284 } })} />)
    const band = block("Result").querySelector("[data-band]")
    expect(band).not.toHaveClass("tinted-ok")
    expect(text(band)).toContain("1,283 of 1,284 packages in Nexus")
  })

  it("lists the CVEs left worst first with their ids, fix or No fixed version, its next major and the reason in full", () => {
    const left: Signed["left"] = [
      { dependency: "request", version: "2.88.2", id: "CVE-2023-28155", severity: "MEDIUM", package: "request", fixedIn: "", reason: "Deprecated, no fix." },
      { dependency: "request", version: "2.88.2", id: "CVE-2023-28156", severity: "MEDIUM", package: "request", fixedIn: "" },
      { dependency: "request", version: "2.88.2", id: "CVE-2023-28157", severity: "MEDIUM", package: "request", fixedIn: "" },
      ...Array.from({ length: 40 }, (_, i) => ({ dependency: "electron", version: "22.3.27", id: `CVE-2024-${String(1000 + i)}`, severity: i < 2 ? "CRITICAL" : "LOW", package: "electron", fixedIn: "23.3.13" })),
      { dependency: "vm2", version: "3.9.19", id: "CVE-2023-37466", severity: "CRITICAL", package: "vm2", fixedIn: "" },
      { dependency: "vm2", version: "3.9.19", id: "CVE-2023-37903", severity: "CRITICAL", package: "vm2", fixedIn: "", reason: "x".repeat(300) },
      { dependency: "xlsx", version: "0.18.5", id: "CVE-2023-30533", severity: "HIGH", package: "xlsx", fixedIn: "0.18.6" },
      { dependency: "ip", version: "2.0.1", id: "CVE-2024-29415", severity: "HIGH", package: "ip", fixedIn: "" },
      { dependency: "ip", version: "2.0.1", id: "CVE-2024-29416", severity: "HIGH", package: "ip", fixedIn: "" },
    ]
    render(<Report report={report({ review: { ...report().review, signed: signed({ left }) } })} />)
    const region = block(/known CVEs left/)
    expect(text(region.querySelector("h2, h3"))).toBe("48 known CVEs left in 5 packages")
    const rows = [...region.querySelectorAll("[data-dependency]")]
    expect(rows.map((r) => r.getAttribute("data-dependency"))).toEqual(["electron@22.3.27", "vm2@3.9.19", "ip@2.0.1", "xlsx@0.18.5", "request@2.88.2"])
    expect(text(rows[1])).toContain("CVE-2023-37466")
    expect(text(rows[1])).toContain("No fixed version")
    expect(text(rows[1])).toContain("x".repeat(300))
    expect(text(rows[0])).toContain("23.3.13 its next major")
    expect(text(rows[3])).toContain("0.18.6")
    expect(text(rows[3])).not.toContain("next major")
    const ids = within(rows[0] as HTMLElement).getByRole("button", { name: "Show the 40 ids" })
    expect(ids).toHaveAttribute("aria-expanded", "false")
    expect(text(rows[0])).not.toContain("CVE-2024-1039")
    fireEvent.click(ids)
    expect(ids).toHaveAttribute("aria-expanded", "true")
    expect(text(rows[0])).toContain("CVE-2024-1039")
  })

  it("lists each jump with its family, its moves and its reason in full", () => {
    const long = (n: number) => `${n} ${"r".repeat(296)}`
    const jumps: Signed["jumps"] = [
      { family: "React 19", packages: [{ name: "react", from: "18.3.1", to: "19.2.0" }, { name: "react-dom", from: "18.3.1", to: "19.2.0" }], reason: long(1) },
      ...Array.from({ length: 11 }, (_, i) => ({ packages: [{ name: `lone-${i}`, from: "1.0.0", to: "2.0.0" }], reason: long(i + 2) })),
    ]
    render(<Report report={report({ packages: { inNexus: 1300, total: 1300 }, review: { ...report().review, signed: signed({ jumps }) } })} />)
    const region = block(/^Major jumps/)
    const entries = [...region.querySelectorAll("[data-jump]")]
    expect(entries).toHaveLength(12)
    expect(text(entries[0])).toContain("React 19")
    expect(text(entries[0])).toContain("2 packages")
    expect(text(entries[0])).toContain("react 18.3.1 to 19.2.0")
    expect(text(entries[0])).toContain(long(1))
    expect(text(entries[11])).toContain("lone-10")
    expect(text(entries[11])).toContain(long(12))
    expect(text(block("Result").querySelector("[data-band]"))).toContain("1,300 packages in Nexus")
  })

  it("groups the changes with their counts and no Left column", () => {
    render(<Report report={report()} />)
    const changes = block("Changes")
    expect(within(changes).getByRole("heading", { name: "2 packages updated" })).toBeInTheDocument()
    expect(within(changes).getByRole("heading", { name: "1 package kept on its major" })).toBeInTheDocument()
    expect(within(changes).getByRole("heading", { name: "131 packages unchanged" })).toBeInTheDocument()
    expect(text(changes)).toContain("134 direct dependencies")
    const updated = within(changes).getAllByRole("table")[0]
    expect(within(updated).getAllByRole("columnheader").map(text)).toEqual(["Package", "Version", "Known CVEs fixed"])
    expect(within(within(updated).getAllByRole("row")[1]).getAllByRole("cell").map(text)).toEqual(["package-00", "1.0.0 to 1.0.1", "1 critical"])
    expect(text(changes)).toContain("webpack-dev-server")
    expect(text(changes)).toContain("5.2.1")
  })

  it("shows 15 then Show all and opens the rest in place", () => {
    const updates = Array.from({ length: 23 }, (_, i) => update(i))
    render(<Report report={report({ review: { ...report().review, signed: signed({ updates }) } })} />)
    const changes = block("Changes")
    const table = within(changes).getAllByRole("table")[0]
    expect(within(table).getAllByRole("row")).toHaveLength(16)
    const all = within(changes).getByRole("button", { name: "Show all 23" })
    expect(all).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(all)
    expect(within(table).getAllByRole("row")).toHaveLength(24)
    expect(all).toHaveAttribute("aria-expanded", "true")
  })

  it("gives a group of 0 nothing to open", () => {
    render(<Report report={report({ review: { ...report().review, signed: signed({ updates: [], kept: [], unchanged: 0 }) } })} />)
    const changes = block("Changes")
    expect(within(changes).getByRole("heading", { name: "0 packages updated" })).toBeInTheDocument()
    expect(within(changes).getByRole("heading", { name: "0 packages kept on their major" })).toBeInTheDocument()
    expect(within(changes).queryByRole("button")).toBeNull()
    expect(within(changes).queryByRole("table")).toBeNull()
  })

  it("lists each yanked release with the index's reason and the reason it was carried", () => {
    const yanked: Signed["yanked"] = [
      { dependency: "urllib3", version: "2.0.0", indexReason: "Broken wheel metadata", reason: "Pinned by the vendor SDK" },
      { dependency: "attrs", version: "21.1.0", reason: "Only the tests import it" },
    ]
    render(<Report report={report({ ecosystem: "pip", review: { ...report().review, signed: signed({ yanked }) } })} />)
    const region = block(/yanked/)
    const rows = [...region.querySelectorAll("[data-yanked]")]
    expect(rows).toHaveLength(2)
    expect(text(rows[0])).toContain("urllib3 2.0.0")
    expect(text(rows[0])).toContain("The index says: Broken wheel metadata")
    expect(text(rows[0])).toContain("Pinned by the vendor SDK")
    expect(text(rows[1])).not.toContain("The index says")
    expect(text(rows[1])).toContain("Only the tests import it")
  })

  it("ends with Integrity, the database date only when the review carries it, and the three checks with one Compare", () => {
    const { container, unmount } = render(<Report report={report()} />)
    const integrity = block("Integrity")
    expect([...container.querySelectorAll("article > section")].at(-1)).toBe(integrity)
    expect(text(integrity)).toContain("web-portal-2026-11-25.tar.gz")
    expect(text(integrity)).toContain("96.5 MB")
    expect(text(within(integrity).getByText("CVE database").nextElementSibling)).toBe("24 Nov 2026")
    expect(text(integrity)).toContain("sealift 0.9.0")
    expect(within(integrity).getAllByRole("button", { name: "Compare" })).toHaveLength(1)
    expect(within(integrity).getByRole("button", { name: /^signing key's sha256/ })).toBeInTheDocument()
    expect(within(integrity).getByRole("button", { name: /^archive's sha256/ })).toBeInTheDocument()
    expect(text(integrity)).toContain("1,284 of 1,284")
    unmount()
    render(<Report report={report({ review: { ...report().review, cveDatabase: undefined } })} />)
    expect(text(block("Integrity"))).not.toContain("CVE database")
  })

  it("names the importer once and no reviewer, and dates no reason", () => {
    const { container } = render(<Report report={report()} />)
    expect(text(container).match(/lea\.martin/g)).toHaveLength(1)
    expect(text(container)).not.toMatch(/review(ed|er)/i)
    const reason = screen.getByText(new RegExp(REASON))
    expect(text(reason.parentElement)).not.toMatch(/\d{1,2} (Nov|Oct)|today|yesterday/)
  })

  it("shows no Signals figure and no release age", () => {
    const { container } = render(<Report report={report()} />)
    expect(text(container)).not.toMatch(/Signals|released|release age/i)
  })

  it("renders a reason as text", () => {
    const evil = "<img src=x onerror=alert(1)><b>bold</b>"
    const left = [{ dependency: "a", version: "1.0.0", id: "CVE-1", severity: "HIGH", package: "a", fixedIn: "", reason: evil }]
    const jumps = [{ family: "<i>fam</i>", packages: [{ name: "b", from: "1.0.0", to: "2.0.0" }], reason: evil }]
    const { container } = render(<Report report={report({ review: { ...report().review, signed: signed({ left, jumps }) } })} />)
    expect(container.querySelector("img, b:not([class]), i")).toBeNull()
    expect(screen.getAllByText(new RegExp(evil.replace(/[()]/g, "\\$&")))).toHaveLength(2)
  })

  it("reads the report again every 5 s while queued or running", () => {
    expect(reportPollInterval(report({ outcome: "queued" }))).toBe(5000)
    expect(reportPollInterval(report({ outcome: "running" }))).toBe(5000)
    expect(reportPollInterval(report())).toBe(false)
    expect(reportPollInterval(report({ outcome: "incomplete" }))).toBe(false)
    expect(reportPollInterval(undefined)).toBe(false)
  })
})
