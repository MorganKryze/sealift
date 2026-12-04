import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { reportPollInterval, type ImportReport } from "@/import/api/queries"

import { Report, reportAddress } from "./report"
import { ReportNotFound } from "./report-states"

vi.mock("@tanstack/react-router", () => ({
  Link: ({ to, params, children, ...rest }: { to: string; params?: Record<string, string>; children: ReactNode }) => (
    <a href={to.replace(/\$(\w+)/g, (_, k: string) => encodeURIComponent(params?.[k] ?? ""))} {...rest}>
      {children}
    </a>
  ),
}))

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

  it("shows the word link beside Copy from md up, hidden below", () => {
    render(<Report report={report()} />)
    const word = within(screen.getByRole("button", { name: "Copy link" })).getByText("link")
    expect(word).toHaveClass("max-md:hidden")
    expect(word.closest("[aria-hidden]")).not.toBeNull()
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
    expect(heads).toEqual(["Known CVEs", "critical", "high", "medium", "low", "Major jumps", "Signals"])
    const cells = within(table).getAllByRole("cell").map(text)
    expect(cells).toEqual(["25 to 2 −23", "1 to 0 −1", "10 to 1 −9", "11 to 1 −10", "3 to 0 −3", "0", "Not checked, sealed before signals"])
    unmount()
    const figures = { updated: 1, cvesBefore: [0, 0, 0, 0, 2], cvesAfter: [0, 0, 0, 0, 3], carried: 0, jumps: 4 }
    render(<Report report={report({ review: { ...report().review, figures } })} />)
    const withUnknown = within(block("Result")).getAllByRole("table")[0]
    expect(within(withUnknown).getAllByRole("columnheader").map(text)).toContain("unknown")
    expect(within(withUnknown).getAllByRole("cell").map(text)).toEqual(["2 to 3 +1", "0 to 0 0", "0 to 0 0", "0 to 0 0", "0 to 0 0", "2 to 3 +1", "4", "Not checked, sealed before signals"])
  })

  it("keeps the unknown column when only the before count has unknown CVEs", () => {
    const figures = { updated: 1, cvesBefore: [0, 1, 0, 0, 2], cvesAfter: [0, 0, 0, 0, 0], carried: 0, jumps: 0 }
    render(<Report report={report({ review: { ...report().review, figures } })} />)
    const table = within(block("Result")).getAllByRole("table")[0]
    expect(within(table).getAllByRole("columnheader").map(text)).toContain("unknown")
    expect(within(table).getAllByRole("cell").map(text)).toEqual(["3 to 0 −3", "0 to 0 0", "1 to 0 −1", "0 to 0 0", "0 to 0 0", "2 to 0 −2", "0", "Not checked, sealed before signals"])
  })

  it("shows the before counts and not checked together without an after count", () => {
    const figures = { updated: 17, cvesBefore: [1, 10, 11, 3, 0], carried: 1, jumps: 0 }
    render(<Report report={report({ review: { ...report().review, figures } })} />)
    const cells = within(within(block("Result")).getAllByRole("table")[0]).getAllByRole("cell").map(text)
    expect(cells).toEqual(["25 not checked together", "1", "10", "11", "3", "0", "Not checked, sealed before signals"])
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

  it("lists each jump with its family, its package count and its reason in full", () => {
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
    expect(text(entries[0])).not.toContain("18.3.1")
    expect(text(entries[0])).toContain(long(1))
    expect(text(entries[11])).toContain("lone-10")
    expect(text(entries[11])).toContain(long(12))
    expect(text(block("Result").querySelector("[data-band]"))).toContain("1,300 packages in Nexus")
  })

  it("groups the packages on a major jump by family first in Changes", () => {
    const jumps: Signed["jumps"] = [
      { family: "React 19", packages: [{ name: "react", from: "18.3.1", to: "19.2.0" }, { name: "react-dom", from: "18.3.1", to: "19.2.0" }], reason: "Moved in PR #508" },
      { packages: [{ name: "uuid", from: "9.0.1", to: "13.0.0" }], reason: "Only v4 ids" },
    ]
    render(<Report report={report({ review: { ...report().review, signed: signed({ jumps }) } })} />)
    const changes = block("Changes")
    const group = within(changes).getByRole("heading", { name: "3 packages on a major jump" }).closest("section") as HTMLElement
    expect(changes.querySelector("section")).toBe(group)
    expect(text(group)).toContain("in 2 families")
    const rows = within(group).getAllByRole("row").map((r) => [...r.children].map(text).join(" "))
    expect(rows).toEqual(["Package Version", "React 19 · 2 packages", "react 18.3.1 to 19.2.0", "react-dom 18.3.1 to 19.2.0", "uuid · 1 package", "uuid 9.0.1 to 13.0.0"])
  })

  it("draws no major jump group when nothing jumped", () => {
    render(<Report report={report()} />)
    expect(within(block("Changes")).queryByRole("heading", { name: /on a major jump/ })).toBeNull()
  })

  it("says Kept on its major on a left CVE row the review kept on its major", () => {
    render(<Report report={report()} />)
    const kept = document.querySelector('[data-dependency="webpack-dev-server@4.15.2"]') as HTMLElement
    expect(text(kept)).toContain("Kept on its major")
    const carried = document.querySelector('[data-dependency="html-minifier@4.0.0"]') as HTMLElement
    expect(text(carried)).not.toContain("Kept on its major")
  })

  it("draws the Major jumps figure in the jump colour once something jumped", () => {
    const { unmount } = render(<Report report={report()} />)
    const last = () => within(within(block("Result")).getAllByRole("table")[0]).getAllByRole("cell").at(-2)
    expect(last()).not.toHaveClass("text-info")
    unmount()
    const figures = { updated: 1, cvesBefore: [0, 0, 0, 0, 0], cvesAfter: [0, 0, 0, 0, 0], carried: 0, jumps: 15 }
    render(<Report report={report({ review: { ...report().review, figures } })} />)
    expect(last()).toHaveClass("text-info")
  })

  it("counts a dependency updated on its major and kept from the next once, as the Review does", () => {
    const kept = { name: "package-00", version: "1.0.1", jump: "2.0.0" }
    const jumps = [{ family: "", packages: [{ name: "next", from: "13.5.6", to: "14.2.3" }, { name: "next", from: "13.5.6", to: "15.0.0" }], reason: REASON }]
    render(<Report report={report({ review: { ...report().review, signed: signed({ kept: [kept], jumps, unchanged: 0 }) } })} />)
    expect(text(block("Changes"))).toContain("3 direct dependencies")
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

  it("shows no release age", () => {
    const { container } = render(<Report report={report()} />)
    expect(text(container)).not.toMatch(/released|release age/i)
  })

  it("renders a reason as text", () => {
    const evil = "<img src=x onerror=alert(1)><b>bold</b>"
    const left = [{ dependency: "a", version: "1.0.0", id: "CVE-1", severity: "HIGH", package: "a", fixedIn: "", reason: evil }]
    const jumps = [{ family: "<i>fam</i>", packages: [{ name: "b", from: "1.0.0", to: "2.0.0" }], reason: evil }]
    const { container } = render(<Report report={report({ review: { ...report().review, signed: signed({ left, jumps }) } })} />)
    expect(container.querySelector("img, b:not([class]), i")).toBeNull()
    expect(screen.getAllByText(new RegExp(evil.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")))).toHaveLength(2)
  })

  it("lists Packages added with hidden ones under their package, 15 then Show all", () => {
    const named = Array.from({ length: 20 }, (_, i) => ({ name: `added-${String(i).padStart(2, "0")}`, version: "1.0.0" }))
    const hidden = ["hid-a", "hid-b", "hid-c"].map((name) => ({ name, version: "2.0.0", via: "added-00" }))
    render(<Report report={report({ review: { ...report().review, signed: signed({ added: [...named, ...hidden] }) } })} />)
    const region = block("Packages added")
    const table = within(region).getByRole("table")
    const rows = () => within(table).getAllByRole("row").map((r) => [...r.children].map(text).join(" "))
    // 15 packages before Show all, the via row aside: it names no package.
    expect(rows()).toHaveLength(17)
    expect(rows().slice(0, 7)).toEqual(["Package Version", "added-00 1.0.0", "via added-00 · 3 packages", "hid-a 2.0.0", "hid-b 2.0.0", "hid-c 2.0.0", "added-01 1.0.0"])
    // A via row heads its own row group only, never the named rows after it.
    const group = within(table).getByRole("rowheader", { name: "via added-00 · 3 packages" }).closest("tbody")
    expect(group && [...group.rows].map((r) => [...r.children].map(text).join(" "))).toEqual(["via added-00 · 3 packages", "hid-a 2.0.0", "hid-b 2.0.0", "hid-c 2.0.0"])
    const all = within(region).getByRole("button", { name: "Show all 23" })
    expect(all).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(all)
    expect(rows()).toHaveLength(25)
    expect(rows().at(-1)).toBe("added-19 1.0.0")
    expect(all).toHaveAttribute("aria-expanded", "true")
  })

  it("lists a hidden package brought by a moved dependency under its own via after the named ones", () => {
    const jumps = [{ family: "React 19", packages: [{ name: "react-dom", from: "18.3.1", to: "19.1.0" }], reason: REASON }]
    const added = [
      { name: "chart-kit", version: "1.0.0" },
      { name: "scheduler", version: "0.26.0", via: "react-dom" },
      { name: "chart-core", version: "1.0.0", via: "chart-kit" },
      { name: "tslib", version: "2.8.1", via: "package-01" },
      { name: "date-fns", version: "4.1.0" },
    ]
    render(<Report report={report({ review: { ...report().review, signed: signed({ added, jumps }) } })} />)
    const region = block("Packages added")
    expect(within(region).getByRole("heading", { name: "2 packages added" })).toBeInTheDocument()
    expect(within(region).getByText("and 3 hidden packages")).toBeInTheDocument()
    const rows = within(within(region).getByRole("table")).getAllByRole("row").map((r) => [...r.children].map(text).join(" "))
    expect(rows).toEqual([
      "Package Version", "chart-kit 1.0.0", "via chart-kit · 1 package", "chart-core 1.0.0", "date-fns 4.1.0",
      "via react-dom · 1 package", "scheduler 0.26.0", "via package-01 · 1 package", "tslib 2.8.1",
    ])
  })

  it("shows each peer conflict with its reason in full", () => {
    const long = (n: number) => `${n} ${"p".repeat(298)}`
    const peers: NonNullable<Signed["peers"]> = [
      { dependency: "react-beautiful-dnd", version: "13.1.1", peer: "react", range: "^16.8.5 || ^17.0.0 || ^18.0.0", projectVersion: "19.1.0", reason: long(1) },
      { dependency: "react-beautiful-dnd", version: "13.1.1", peer: "react-dom", range: "^18.0.0", projectVersion: "19.1.0", reason: long(2) },
      { dependency: "legacy-grid", version: "2.0.0", peer: "react", range: "^17.0.0", projectVersion: "19.1.0", reason: long(3) },
    ]
    render(<Report report={report({ review: { ...report().review, signed: signed({ peers }) } })} />)
    const region = block(/peer conflicts/)
    expect(block("Result")).toContainElement(region)
    const entries = [...region.querySelectorAll("[data-peer]")]
    expect(entries).toHaveLength(3)
    expect(text(entries[0])).toContain("react-beautiful-dnd 13.1.1")
    expect(text(entries[0])).toContain("peer react ^16.8.5 || ^17.0.0 || ^18.0.0, project 19.1.0")
    expect(text(entries[0])).toContain(long(1))
    expect(text(entries[1])).toContain("peer react-dom ^18.0.0, project 19.1.0")
    expect(text(entries[2])).toContain("legacy-grid 2.0.0")
    expect(text(entries[2])).toContain(long(3))
  })

  it("renders a peer's range and reason as text", () => {
    const evil = "<img src=x onerror=alert(1)><b>bold</b>"
    const peers = [{ dependency: "a", version: "1.0.0", peer: "react", range: `<i>${evil}</i>`, projectVersion: "19.1.0", reason: evil }]
    const added = [{ name: "a", version: "1.0.0" }]
    const { container } = render(<Report report={report({ review: { ...report().review, signed: signed({ peers, added }) } })} />)
    expect(container.querySelector("img, b:not([class]), i")).toBeNull()
    expect(text(block(/peer conflict/))).toContain(`peer react <i>${evil}</i>, project 19.1.0`)
    expect(text(block(/peer conflict/))).toContain(evil)
  })

  it("lists Not in this archive with the host and the reason in full, 15 then Show all", () => {
    const reason = (n: number) => `${n} ${"r".repeat(298)}`
    const missing: NonNullable<Signed["missing"]> = Array.from({ length: 17 }, (_, i) => ({
      dependency: i === 0 ? `@${"s".repeat(100)}/${"n".repeat(112)}` : `dep-${String(i).padStart(2, "0")}`,
      version: i === 0 ? `1.0.0-${"a".repeat(58)}` : "0.20.3",
      registry: i === 0 ? `${"h".repeat(63)}.${"o".repeat(63)}.${"s".repeat(63)}.${"t".repeat(61)}:8443` : "registry.npmjs.org",
      reason: reason(i),
    }))
    render(<Report report={report({ review: { ...report().review, signed: signed({ missing }) } })} />)
    const region = block(/^Not in this archive/)
    expect(block("Result")).toContainElement(region)
    expect(text(region.querySelector("h3")!)).toBe("Not in this archive, 17 dependencies")
    const entries = () => [...region.querySelectorAll("[data-missing]")]
    expect(entries()).toHaveLength(15)
    expect(text(entries()[0])).toContain(`${missing[0].dependency} ${missing[0].version}`)
    expect(text(entries()[0])).toContain(`Not on ${missing[0].registry}`)
    expect(text(entries()[0])).toContain(reason(0))
    expect(text(entries()[14])).toContain("dep-14 0.20.3")
    const all = within(region).getByRole("button", { name: "Show all 17" })
    expect(all).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(all)
    expect(entries()).toHaveLength(17)
    expect(text(entries()[16])).toContain(reason(16))
    expect(within(region).getByRole("button", { name: "Show fewer" })).toHaveAttribute("aria-expanded", "true")
  })

  it("renders a left-out reason as text", () => {
    const evil = "<img src=x onerror=alert(1)><b>bold</b>"
    const missing = [{ dependency: "xlsx", version: "0.20.3", registry: "registry.npmjs.org", reason: evil }]
    const { container } = render(<Report report={report({ review: { ...report().review, signed: signed({ missing }) } })} />)
    expect(container.querySelector("img, b:not([class]), i")).toBeNull()
    expect(text(block(/^Not in this archive/))).toContain(evil)
    expect(within(block(/^Not in this archive/)).queryByRole("button", { name: /Show all/ })).toBeNull()
  })

  it("shows no Packages added block for an update", () => {
    render(<Report report={report()} />)
    expect(screen.queryByRole("region", { name: "Packages added" })).toBeNull()
    expect(screen.queryByRole("region", { name: /Not in this archive/ })).toBeNull()
    expect(screen.queryByRole("region", { name: /peer conflict/ })).toBeNull()
    expect(screen.queryByText(/\b(add|added|update)\b/i, { selector: "h1, h1 + p" })).toBeNull()
  })

  it("reads the report again every 5 s while queued or running", () => {
    expect(reportPollInterval(report({ outcome: "queued" }))).toBe(5000)
    expect(reportPollInterval(report({ outcome: "running" }))).toBe(5000)
    expect(reportPollInterval(report())).toBe(false)
    expect(reportPollInterval(report({ outcome: "incomplete" }))).toBe(false)
    expect(reportPollInterval(undefined)).toBe(false)
  })
})

describe("the report of an old or unfinished import", () => {
  const ID = "20261126T054100Z-a1b2c3d4"
  const none = (state: ImportReport["review"]["state"], over: Partial<ImportReport["review"]> = {}): ImportReport["review"] => ({ state, ...over })
  const old = (over: Partial<ImportReport> = {}) => report({ crossing: undefined, sealedBy: "0.7.0", importedBy: "0.7.0", review: none("not-carried"), ...over })
  const missing: ImportReport["missing"] = [
    { name: "@next/swc-linux-x64-gnu", version: "15.5.6", file: "swc.tgz", kind: "nexus", nexusStatus: 413 },
    { name: "@types/node", version: "22.10.2", file: "node.tgz", kind: "nexus" },
    { name: "typescript", version: "5.6.3", file: "typescript.tgz", kind: "interrupted" },
    { name: "left-pad", version: "1.3.0", file: "left-pad.tgz" },
  ]
  const incomplete = (over: Partial<ImportReport> = {}) => report({ outcome: "incomplete", packages: { inNexus: 1280, total: 1284 }, missing, checks: { ...report().checks, packages: "not-checked" }, ...over })
  const refused = (over: Partial<ImportReport> = {}) =>
    report({
      outcome: "refused", crossing: undefined, sealedBy: undefined, endedAt: "2026-11-26T05:31:00Z", packages: { inNexus: 0, total: 0 }, archive: {},
      checks: { signature: "failed", archive: "not-checked", packages: "not-checked", publicKeySha256: KEY, refusal: "the manifest is signed by another key" },
      review: none("not-read"), ...over,
    })
  const band = () => document.querySelector("[data-band]") as HTMLElement

  it("says Not carried by this archive once with no figure", () => {
    render(<Report report={old()} />)
    expect(screen.getAllByText("Not carried by this archive")).toHaveLength(1)
    expect(screen.queryByText(/Not recorded by this import/)).toBeNull()
    expect(screen.queryByRole("table")).toBeNull()
    expect(screen.queryByRole("heading", { name: "Changes" })).toBeNull()
    expect(text(band())).toContain("1,284 packages in Nexus")
    expect(text(block("Integrity"))).toContain("sealift 0.7.0")
  })

  it("says Not recorded by this import for a record that kept no review", () => {
    render(<Report report={old({ sealedBy: "0.8.0", review: none("not-recorded") })} />)
    expect(screen.getAllByText("Not recorded by this import")).toHaveLength(1)
    expect(screen.queryByText(/Not carried by this archive/)).toBeNull()
    expect(screen.queryByRole("table")).toBeNull()
  })

  it("shows a 0.8.0 record's figures and Not recorded in place of its lists", () => {
    const figures = report().review.figures
    render(<Report report={report({ sealedBy: "0.8.0", importedBy: "0.8.0", review: none("figures", { figures }) })} />)
    expect(screen.getByRole("table")).toBeInTheDocument()
    expect(screen.getAllByText("Not recorded by this import")).toHaveLength(1)
    expect(text(screen.getByText("Not recorded by this import").parentElement)).toMatch(/CVEs left, major jumps, changes/)
    expect(screen.queryByRole("region", { name: /known CVEs? left/ })).toBeNull()
    expect(screen.queryByRole("heading", { name: "Changes" })).toBeNull()
  })

  it("says The signed review could not be read with its problem", () => {
    const problem = "review.left[3].reason is longer than 4,096 characters"
    render(<Report report={report({ review: none("kept-out", { problem }) })} />)
    const said = screen.getByText("The signed review could not be read")
    expect(text(said.parentElement)).toContain(problem)
    expect(screen.queryByRole("table")).toBeNull()
    expect(screen.queryByRole("heading", { name: "Changes" })).toBeNull()
  })

  it("turns the band amber with its word and the count of total", () => {
    for (const [outcome, word] of [["incomplete", "Not complete"], ["cancelled", "Cancelled"], ["interrupted", "Interrupted"]]) {
      const { unmount } = render(<Report report={incomplete({ outcome })} />)
      expect(band()).toHaveAttribute("data-tone", "warn")
      expect(text(band())).toMatch(new RegExp(`^${word} 1,280 of 1,284 packages in Nexus · npm-internal`))
      expect(screen.getByRole("table", { name: /^Known CVEs/ })).toBeInTheDocument()
      expect(screen.getByRole("heading", { name: "Changes" })).toBeInTheDocument()
      unmount()
    }
  })

  it("lists each package not in Nexus with its cause's words", () => {
    render(<Report report={incomplete()} />)
    const list = block("4 packages not in Nexus")
    const rows = within(list).getAllByRole("row").slice(1).map((r) => text(r))
    expect(rows).toEqual([
      "@next/swc-linux-x64-gnu 15.5.6 Too large for Nexus",
      "@types/node 22.10.2 No answer from Nexus",
      "typescript 5.6.3 Stopped before it was published",
      "left-pad 1.3.0 Not in Nexus",
    ])
    expect(text(list)).not.toMatch(/413|answered|HTTP/)
  })

  it("offers Open the import to the importer and tells another reader only the importer can retry", () => {
    const { unmount } = render(<Report report={incomplete()} viewer="lea.martin" />)
    expect(within(band()).getByRole("link", { name: "Open the import" })).toHaveAttribute("href", `/imports/${ID}`)
    expect(text(band())).not.toContain("only the importer can retry it")
    unmount()
    for (const viewer of ["karim.benali", undefined]) {
      const view = render(<Report report={incomplete()} viewer={viewer} />)
      expect(within(band()).queryByRole("link")).toBeNull()
      expect(text(band())).toContain("only the importer can retry it")
      view.unmount()
    }
  })

  it("turns the band red with Refused and says Not read once", () => {
    render(<Report report={refused()} viewer="karim.benali" />)
    expect(band()).toHaveAttribute("data-tone", "bad")
    expect(text(band())).toBe("Refused 0 packages published")
    expect(screen.getAllByText("Not read")).toHaveLength(1)
    expect(text(screen.getByText("Not read").parentElement)).toContain("Known CVEs, updates, major jumps, reasons carried")
    expect(screen.queryByRole("table")).toBeNull()
    expect(screen.getAllByText("the manifest is signed by another key")).toHaveLength(1)
    expect(screen.queryByRole("button", { name: "Compare" })).toBeNull()
    expect(screen.getByRole("heading", { level: 1, name: "web-portal-2026-11-25.tar.gz" })).toBeInTheDocument()
  })

  it("shows a neutral band with the count so far and the figures once verified", () => {
    const { unmount } = render(<Report report={report({ outcome: "running", endedAt: undefined, packages: { inNexus: 0, total: 1284 }, crossing: undefined, review: none("waiting") })} viewer="lea.martin" />)
    expect(band()).toHaveAttribute("data-tone", "neutral")
    expect(text(band())).toMatch(/^Running 0 of 1,284 packages in Nexus so far · npm-internal · Open the import$/)
    expect(screen.queryByRole("table")).toBeNull()
    expect(screen.getByText("Not read yet")).toBeInTheDocument()
    unmount()
    render(<Report report={report({ outcome: "queued", endedAt: undefined, packages: { inNexus: 412, total: 1284 } })} viewer="karim.benali" />)
    expect(text(band())).toMatch(/^Queued 412 of 1,284 packages in Nexus so far/)
    expect(screen.getByRole("table", { name: /^Known CVEs/ })).toBeInTheDocument()
  })

  it("says no import has that address with the id, the count and since when, and Open the audit only", async () => {
    const calls: string[] = []
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      calls.push(url)
      return new Response(JSON.stringify({ from: "", to: "", imports: [], more: 0, damaged: 0, total: 214, oldest: "2026-11-06T09:00:00Z" }), { headers: { "Content-Type": "application/json" } })
    }))
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <ReportNotFound address="/reports/lea.martin/7f3a9c41" />
      </QueryClientProvider>,
    )
    expect(screen.getByRole("heading", { level: 1, name: "No import has this address" })).toBeInTheDocument()
    expect(screen.getByText("7f3a9c41")).toBeInTheDocument()
    expect(await screen.findByText("214 imports since 6 Nov 2026")).toBeInTheDocument()
    expect(screen.getAllByRole("link").map((l) => [l.textContent, l.getAttribute("href")])).toEqual([["Open the audit", "/audit"]])
    expect(screen.queryByRole("button")).toBeNull()
    expect(calls).toHaveLength(1)
    expect(calls[0]).toMatch(/^\/api\/audit\?from=2026-10-31T15%3A00%3A00\.000Z&to=2026-11-30T15%3A00%3A00\.000Z$/)
  })

  it("shows no 0 where the record holds no figure", () => {
    const states: ImportReport[] = [
      old(),
      old({ review: none("not-recorded") }),
      report({ review: none("kept-out", { problem: "review.cves is not a vector" }) }),
      report({ outcome: "running", endedAt: undefined, packages: { inNexus: 3, total: 1284 }, review: none("waiting") }),
    ]
    for (const r of states) {
      const { unmount } = render(<Report report={r} />)
      const result = block("Result")
      expect(within(result).queryAllByText(/^[−+]?0$/)).toEqual([])
      expect(text(result)).not.toMatch(/(^|\s)0 (known|CVE|major|updated)/i)
      unmount()
    }
  })
})

type Signalled = NonNullable<Signed["signals"]>[number]

const CHECKED: NonNullable<Signed["signalsChecked"]> = { day: "2026-12-01", registry: "registry.npmjs.org", osv: "api.osv.dev", lists: [`npm 2026-11-30 sha256:${"a".repeat(64)}`] }
const REGISTRY = { kind: "registry", host: "registry.npmjs.org" }
const RUNS = [
  { from: "1.0.0", to: "1.4.0", count: 24, firstDate: "2022-06-01", lastDate: "2023-06-01", publisher: "floating-ui-bot" },
  { from: "1.5.0", to: "1.7.3", count: 34, firstDate: "2023-07-01", lastDate: "2026-10-14", publisher: "floating-ui-bot", repository: "github.com/floating-ui/floating-ui", workflow: ".github/workflows/release.yml" },
]
const FLOATING: Signalled = {
  name: "@floating-ui/dom",
  version: "1.7.4",
  path: ["@floating-ui/react"],
  signals: [
    { kind: "provenance-gone", seen: "2026-12-01", source: REGISTRY, facts: { attested: false, before: { version: "1.7.3", repository: "github.com/floating-ui/floating-ui", workflow: ".github/workflows/release.yml", statement: "b".repeat(64), logIndex: 152_734_901 } } },
    { kind: "new-publisher", seen: "2026-12-01", source: REGISTRY, facts: { publisher: "fui-release", published: "2026-11-28T09:00:00Z", earlier: RUNS, earlierCount: 2 } },
  ],
  reason: "The project moved its releases to a new npm account on 27 Nov.",
}
const AXIOS: Signalled = {
  name: "axios",
  version: "1.12.2",
  signals: [{ kind: "new-publisher", seen: "2026-12-01", source: REGISTRY, facts: { publisher: "axios-ci", earlier: [{ from: "1.0.0", to: "1.12.1", count: 60, firstDate: "2022-10-04", lastDate: "2025-11-20", publisher: "jasonsaayman" }], earlierCount: 1 } }],
  reason: "The new account is the project's release bot.",
}
const LEFT_PAD: Signalled = { name: "left-pad", version: "1.3.0", signals: [], notRead: ["attestation of 1.3.0"], reason: "" }
const withSignals = (over: Partial<Signed>) => report({ review: { ...report().review, signed: signed({ signalsChecked: CHECKED, ...over }) } })
const signalsFigure = () => document.querySelector("[data-signals-figure]")

describe("signals in the report", () => {
  it("shows Not checked, sealed before signals, never 0", () => {
    render(<Report report={report()} />)
    expect(screen.getByRole("columnheader", { name: /Signals/ })).toBeInTheDocument()
    expect(text(signalsFigure())).toBe("Not checked, sealed before signals")
    expect(screen.queryByRole("region", { name: /signals? in/ })).toBeNull()
  })

  it("bounds Not checked, sealed before signals so the CVE counts keep their width", () => {
    render(<Report report={report()} />)
    const said = within(signalsFigure() as HTMLElement).getByText("Not checked, sealed before signals")
    expect(said).toHaveClass("block", "max-w-36")
  })

  it("says Not recorded under Signals when the record holds the figures alone", () => {
    const figures = report().review.figures
    render(<Report report={report({ sealedBy: "0.12.0", importedBy: "0.12.0", review: { state: "figures", figures } })} />)
    expect(text(signalsFigure())).toBe("Not recorded")
    expect(screen.queryByText(/sealed before signals/)).toBeNull()
    expect(screen.getAllByText("Not recorded by this import")).toHaveLength(1)
  })

  it("shows 0 for a checked archive with no signal", () => {
    render(<Report report={withSignals({})} />)
    expect(text(signalsFigure())).toBe("0")
    expect(screen.queryByRole("region", { name: /signals? in/ })).toBeNull()
  })

  it("lists signals worst first with seen and source", () => {
    render(<Report report={withSignals({ signals: [FLOATING, AXIOS] })} />)
    expect(text(signalsFigure())).toBe("3")
    const block = screen.getByRole("region", { name: "3 signals in 2 packages, carried with 2 reasons" })
    const cves = screen.getByRole("region", { name: /known CVEs? left/ })
    expect(cves.compareDocumentPosition(block) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    const rows = within(block).getAllByRole("listitem").filter((li) => li.hasAttribute("data-signal-row"))
    expect(rows.map((r) => r.querySelector("[data-signal-name]")?.textContent)).toEqual(["@floating-ui/dom", "axios"])
    expect(text(rows[0])).toContain("via @floating-ui/react")
    expect(within(rows[0]).getAllByText("seen 1 Dec · npm registry")).toHaveLength(2)
    expect(within(rows[0]).getByText("Provenance gone")).toBeInTheDocument()
    expect(within(rows[0]).getByText("No attestation; 1.7.3 before it carried one.")).toBeInTheDocument()
    expect(within(rows[0]).getByText(`“${FLOATING.reason}”`)).toBeInTheDocument()
  })

  it("keeps the signed order where it differs from the names' order", () => {
    render(<Report report={withSignals({ signals: [AXIOS, FLOATING] })} />)
    const rows = document.querySelectorAll("[data-signal-row] [data-signal-name]")
    expect([...rows].map((n) => n.textContent)).toEqual(["axios", "@floating-ui/dom"])
  })

  it("counts only the signalled packages that carry a reason in the heading", () => {
    render(<Report report={withSignals({ signals: [FLOATING, { ...AXIOS, reason: "" }] })} />)
    expect(screen.getByRole("region", { name: "3 signals in 2 packages, carried with 1 reason" })).toBeInTheDocument()
  })

  it("opens the evidence in place", () => {
    render(<Report report={withSignals({ signals: [FLOATING, AXIOS] })} />)
    const evidence = screen.getByRole("button", { name: "Evidence for @floating-ui/dom" })
    expect(evidence).toHaveAttribute("aria-expanded", "false")
    expect(screen.queryByText("b".repeat(64))).toBeNull()
    fireEvent.click(evidence)
    expect(evidence).toHaveAttribute("aria-expanded", "true")
    const row = evidence.closest("[data-signal-row]") as HTMLElement
    expect(within(row).getByText("1.0.0 to 1.4.0")).toBeInTheDocument()
    expect(within(row).getByText("34 versions")).toBeInTheDocument()
    const newest = within(row).getByText("1.5.0 to 1.7.3")
    expect(newest.compareDocumentPosition(within(row).getByText("1.0.0 to 1.4.0")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(within(row).getByText("github.com/floating-ui/floating-ui · .github/workflows/release.yml")).toBeInTheDocument()
    expect(within(row).getByText("b".repeat(64))).toBeInTheDocument()
  })

  it("names a pin with the version the resolve would have taken", () => {
    render(<Report report={withSignals({ signals: [AXIOS], pins: [{ name: "ws", from: "8.18.3", to: "8.18.2", path: ["puppeteer"], reason: "Held to the earlier publisher's last version." }] })} />)
    const pin = document.querySelector("[data-pin-row]") as HTMLElement
    expect(text(pin)).toContain("ws pinned to 8.18.2; the resolve would have taken 8.18.3")
    expect(text(pin)).toContain("via puppeteer")
    expect(within(pin).getByText("“Held to the earlier publisher's last version.”")).toBeInTheDocument()
  })

  it("shows a pin an archive signs with no signal", () => {
    render(<Report report={withSignals({ pins: [{ name: "ws", from: "8.18.3", to: "8.18.2", reason: "Held to the earlier publisher's last version." }] })} />)
    expect(text(signalsFigure())).toBe("0")
    const block = screen.getByRole("region", { name: "1 pin" })
    expect(text(block.querySelector("[data-pin-row]"))).toContain("ws pinned to 8.18.2; the resolve would have taken 8.18.3")
    expect(within(block).getByText("“Held to the earlier publisher's last version.”")).toBeInTheDocument()
  })

  it("renders a signal fact as text", () => {
    const hostile: Signalled = { ...AXIOS, signals: [{ ...AXIOS.signals[0], facts: { ...AXIOS.signals[0].facts, publisher: "<img src=x onerror=alert(1)>" } }], reason: "<b>bold</b>" }
    render(<Report report={withSignals({ signals: [hostile] })} />)
    expect(document.querySelector("article img, article b b")).toBeNull()
    expect(screen.getByText(/First version by <img src=x onerror=alert\(1\)>/)).toBeInTheDocument()
    expect(screen.getByText("“<b>bold</b>”")).toBeInTheDocument()
  })

  it("renders the evidence and a pin's reason as text", () => {
    const tag = (field: string) => `<i data-hostile>${field}</i>`
    const [gone, publisher] = FLOATING.signals
    const hostile: Signalled = {
      ...FLOATING,
      signals: [
        { ...gone, facts: { attested: false, before: { version: "1.7.3", builtBy: tag("builder"), repository: tag("repository"), workflow: tag("workflow"), ref: tag("ref"), statement: "b".repeat(64) } } },
        { ...publisher, facts: { ...publisher.facts, earlier: [{ ...RUNS[1], publisher: tag("publisher"), repository: tag("run repository") }], earlierCount: 1 } },
      ],
    }
    render(<Report report={withSignals({ signals: [hostile], pins: [{ name: "ws", from: "8.18.3", to: "8.18.2", reason: tag("pin reason") }] })} />)
    fireEvent.click(screen.getByRole("button", { name: "Evidence for @floating-ui/dom" }))
    expect(document.querySelector("article [data-hostile]")).toBeNull()
    const row = document.querySelector("[data-signal-row]") as HTMLElement
    for (const field of ["builder", "repository", "workflow", "ref", "publisher"]) expect(text(row)).toContain(tag(field))
    expect(text(row)).toContain(`${tag("run repository")} · .github/workflows/release.yml`)
    expect(screen.getByText(`“${tag("pin reason")}”`)).toBeInTheDocument()
  })

  it("shows 20 then Show all", () => {
    const many = Array.from({ length: 25 }, (_, i) => ({ ...AXIOS, name: `package-${String(i).padStart(2, "0")}` }))
    render(<Report report={withSignals({ signals: many })} />)
    const rows = () => document.querySelectorAll("[data-signal-row]")
    expect(rows()).toHaveLength(20)
    expect(screen.getByText("20 of 25")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Show all 25 packages" }))
    expect(rows()).toHaveLength(25)
  })

  it("never draws a checked 0 while a package's signals were not read", () => {
    const { unmount } = render(<Report report={withSignals({})} />)
    expect(signalsFigure()?.querySelector(".text-good")).not.toBeNull()
    unmount()
    render(<Report report={withSignals({ signals: [LEFT_PAD] })} />)
    const figure = signalsFigure() as HTMLElement
    expect(figure.querySelector(".text-good")).toBeNull()
    expect(text(figure)).toMatch(/^0/)
    expect(within(figure).getByText("Signals not available for 1 package")).toBeInTheDocument()
  })

  it("names each package whose signals were not read, as the Review does", () => {
    render(<Report report={withSignals({ signals: [LEFT_PAD] })} />)
    const block = screen.getByRole("region", { name: "Signals not available for 1 package" })
    expect(text(block)).toContain("left-pad 1.3.0 Not read: attestation of 1.3.0.")
    expect(block.querySelector("[data-signal-row]")).toBeNull()
  })

  it("lists the packages not read after the signalled ones, apart from them", () => {
    render(<Report report={withSignals({ signals: [AXIOS, LEFT_PAD] })} />)
    expect(text(signalsFigure())).toMatch(/^1/)
    expect(within(signalsFigure() as HTMLElement).getByText("Signals not available for 1 package")).toBeInTheDocument()
    const block = screen.getByRole("region", { name: "1 signal in 1 package, carried with 1 reason" })
    expect([...block.querySelectorAll("[data-signal-name]")].map((n) => n.textContent)).toEqual(["axios"])
    const unread = within(block).getByRole("group", { name: "Signals not available for 1 package" })
    expect(text(unread)).toContain("left-pad 1.3.0 Not read: attestation of 1.3.0.")
  })

  it("says what was not read on a signalled package's row", () => {
    render(<Report report={withSignals({ signals: [{ ...AXIOS, notRead: ["dates of earlier versions"] }] })} />)
    const row = document.querySelector("[data-signal-row]") as HTMLElement
    expect(within(row).getByText("Not read: dates of earlier versions.")).toBeInTheDocument()
  })

  it("shows 20 packages not read then Show all", () => {
    const many = Array.from({ length: 25 }, (_, i) => ({ ...LEFT_PAD, name: `package-${String(i).padStart(2, "0")}` }))
    render(<Report report={withSignals({ signals: many })} />)
    const block = screen.getByRole("region", { name: "Signals not available for 25 packages" })
    const rows = () => block.querySelectorAll("[data-not-read-row]")
    expect(rows()).toHaveLength(20)
    expect(within(block).getByText("20 of 25")).toBeInTheDocument()
    fireEvent.click(within(block).getByRole("button", { name: "Show all 25 packages" }))
    expect(rows()).toHaveLength(25)
  })
})
