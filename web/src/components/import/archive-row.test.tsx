import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react"
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router"
import { describe, expect, it } from "vitest"

import type { Archive } from "@/import/api/queries"
import type { Attempt, Import, ReportPackage } from "@/import/lib/outcome"

import { ArchiveRow, crossingLabel, HomeArchiveRow } from "./archive-row"

const KEY = "packages/npm/2026-11-05-reports/packages_npm.tar.gz"

const pkg = (state: string): ReportPackage => ({ name: "left-pad", version: "1.3.0", file: "x.tgz", state, reason: "", note: "" })

function attempt(outcome: string, packages: ReportPackage[], over: Partial<Attempt> = {}, reason = ""): Attempt {
  return {
    n: 1, status: "ended", outcome,
    report: {
      outcome, reason, unencrypted: false, importVersion: "0.5.0",
      archive: { file: "", sha256: "", size: 0 }, toolVersion: "", analysisId: "",
      target: { os: "", cpu: "", libc: "", node: "", pnpmVer: "" }, nexus: { url: "", repository: "" },
      counts: { published: 0, present: 0, failed: 0 }, packages,
    },
    ...over,
  }
}

const imp = (outcome: string, attempts: Attempt[]): Import => ({
  id: "20261105T090000Z-0000a001", createdAt: "2026-11-05T09:00:00Z", expectedSha256: "", outcome, archiveRemoved: false, attempts,
  archive: { key: KEY, etag: "\"a\"", size: 1 }, manifest: { key: "m", etag: "\"b\"", size: 1 },
})

const archive = (over: Partial<Archive> = {}): Archive => ({ key: KEY, size: 5_500_000, modified: "2026-11-05T08:00:00Z", importable: true, ...over })
const withLatest = (outcome: string): Archive => archive({ latestImport: { id: "20261105T090000Z-0000a001", outcome } })

function renderRow(a: Archive, latest?: Import) {
  const root = createRootRoute({ component: () => <ul><ArchiveRow archive={a} latest={latest} /></ul> })
  const page = createRoute({ getParentRoute: () => root, path: "/imports/$importId", component: () => <p>page</p> })
  const router = createRouter({ routeTree: root.addChildren([page]), history: createMemoryHistory({ initialEntries: ["/"] }) })
  render(<QueryClientProvider client={new QueryClient()}><RouterProvider router={router} /></QueryClientProvider>)
}

describe("ArchiveRow", () => {
  it("a row that cannot be imported gives the service's reason and the rule, and no Start", async () => {
    renderRow(archive({ importable: false, reason: "the folder holds more than one archive" }))
    await screen.findByText("Cannot be imported")
    expect(screen.getByText("the folder holds more than one archive")).toBeInTheDocument()
    expect(
      screen.getByText(
        "Keep one archive with its manifest.json and manifest.json.sig side by side, in packages/npm/ for npm or packages/pip/ for pip, at the root or one folder below. sealift 0.4.0 and earlier wrote no manifest.json.sig: export such an archive again.",
      ),
    ).toBeInTheDocument()
    expect(screen.queryByRole("button")).not.toBeInTheDocument()
    expect(screen.queryByRole("link")).not.toBeInTheDocument()
    expect(screen.queryByText("Start")).not.toBeInTheDocument()
  })

  it("offers Start and says Not imported yet without a latest import", async () => {
    renderRow(archive())
    expect(await screen.findByText("Not imported yet")).toBeInTheDocument()
    const start = screen.getByRole("button", { name: "Start import of 2026-11-05-reports/packages_npm.tar.gz" })
    expect(start).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(start)
    expect(start).toHaveAttribute("aria-expanded", "true")
  })

  it.each([
    ["queued", "Follow", "Follow the import of 2026-11-05-reports/packages_npm.tar.gz"],
    ["running", "Follow", "Follow the import of 2026-11-05-reports/packages_npm.tar.gz"],
    ["incomplete", "Open import", "Open import of 2026-11-05-reports/packages_npm.tar.gz"],
    ["interrupted", "Open import", "Open import of 2026-11-05-reports/packages_npm.tar.gz"],
  ])("action from the latest import: %s opens that import", async (outcome, text, name) => {
    renderRow(withLatest(outcome), imp(outcome, [attempt(outcome === "queued" || outcome === "running" ? "" : outcome, [pkg("published")])]))
    const link = await screen.findByRole("link", { name })
    expect(link).toHaveTextContent(text)
    expect(link).toHaveAttribute("href", "/imports/20261105T090000Z-0000a001")
    expect(screen.queryByRole("button", { name: /^Start/ })).not.toBeInTheDocument()
  })

  it("offers Open import for a refused archive of the same files", async () => {
    renderRow(withLatest("refused"), imp("refused", [attempt("refused", [], {}, "a reason")]))
    const link = await screen.findByRole("link", { name: "Open import of 2026-11-05-reports/packages_npm.tar.gz" })
    expect(link).toHaveTextContent("Open import")
    expect(link).toHaveAttribute("href", "/imports/20261105T090000Z-0000a001")
    expect(screen.queryByRole("button", { name: /^Start/ })).not.toBeInTheDocument()
  })

  it("keeps Start for an archive no import has read", async () => {
    renderRow(archive())
    expect(await screen.findByRole("button", { name: "Start import of 2026-11-05-reports/packages_npm.tar.gz" })).toBeInTheDocument()
    expect(screen.queryByRole("link")).not.toBeInTheDocument()
  })

  it.each(["complete"])("action from the latest import: %s offers Start", async (outcome) => {
    renderRow(withLatest(outcome), imp(outcome, [attempt(outcome, [pkg("published")], {}, "a reason")]))
    expect(await screen.findByRole("button", { name: /^Start import of/ })).toBeInTheDocument()
    expect(screen.queryByRole("link")).not.toBeInTheDocument()
  })

  it("says the outcome in words with its counts, and done of total while running", async () => {
    const failed: ReportPackage = { ...pkg("failed"), kind: "nexus", reason: "x" }
    renderRow(withLatest("incomplete"), imp("incomplete", [attempt("incomplete", [pkg("published"), pkg("published"), pkg("present"), failed])]))
    const row = within(await screen.findByRole("listitem"))
    expect(row.getByText("Incomplete")).toBeInTheDocument()
    expect(row.getByText(/published/)).toHaveTextContent("2 published")
    expect(row.getByText(/present/)).toHaveTextContent("1 present")
    expect(row.getByText(/failed/)).toHaveTextContent("1 failed")
  })

  it("says done of total while running", async () => {
    renderRow(withLatest("running"), imp("running", [attempt("", [pkg("published"), pkg("pending"), pkg("pending")], { status: "running" })]))
    expect(await screen.findByText("1 of 3 packages")).toBeInTheDocument()
    expect(screen.getByText("Running")).toBeInTheDocument()
  })

  it("complete and still listed says the archive was kept and why", async () => {
    const kept = attempt("complete", [pkg("published")], { removal: { removed: false, reason: "the archive's ETag changed after the import read it" } })
    renderRow(withLatest("complete"), imp("complete", [kept]))
    expect(await screen.findByText("Kept in MinIO: the archive's ETag changed after the import read it")).toBeInTheDocument()
  })

  it("complete with a removal reason missing says Not recorded", async () => {
    const kept = attempt("complete", [pkg("published")], { removal: { removed: false, reason: "" } })
    renderRow(withLatest("complete"), imp("complete", [kept]))
    expect(await screen.findByText("Kept in MinIO: Not recorded")).toBeInTheDocument()
  })

  it("never says kept when a removal is recorded as done", async () => {
    const gone = attempt("complete", [pkg("published")], { removal: { removed: true, reason: "" } })
    renderRow(withLatest("complete"), imp("complete", [gone]))
    expect(await screen.findByText("Recorded as removed, yet still listed.")).toBeInTheDocument()
    expect(screen.queryByText(/Kept in MinIO/)).not.toBeInTheDocument()
  })

  it("refused shows the reason of the refusal", async () => {
    renderRow(withLatest("refused"), imp("refused", [attempt("refused", [], {}, "the archive's sha256 is aaaa but the expected sha256 is bbbb")]))
    expect(await screen.findByText("Refused")).toBeInTheDocument()
    expect(screen.getByText("the archive's sha256 is aaaa but the expected sha256 is bbbb")).toBeInTheDocument()
  })

  it("names the outcome without counts when the imports list has not answered", async () => {
    renderRow(withLatest("incomplete"))
    expect(await screen.findByText("Incomplete")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /^Open import of/ })).toBeInTheDocument()
  })
})

const FOLDER_KEY = "packages/npm/web-portal-2026-11-20/packages_npm.tar.gz"
const files = [
  { name: "packages_npm.tar.gz", size: 225_000_000, modified: "2026-11-25T10:00:00Z" },
  { name: "manifest.json", size: 310_000, modified: "2026-11-25T10:00:00Z" },
  { name: "manifest.json.sig", size: 214, modified: "2026-11-25T10:00:00Z" },
]
const verified = (over: Partial<Archive> = {}): Archive => ({
  key: FOLDER_KEY, ecosystem: "npm", size: 225_000_000, modified: new Date(2026, 10, 25, 12, 0).toISOString(), importable: true,
  signature: "verified", declaredSize: 225_000_000, files, crossing: { project: "web-portal", sealedAt: "2026-11-25T09:00:00Z", packages: 1284 }, ...over,
})

function renderHomeRow(a: Archive, rank: { project?: string; sameDay: string[] } = { project: a.crossing?.project, sameDay: [a.modified] }) {
  const root = createRootRoute({ component: () => <ul><HomeArchiveRow archive={a} rank={rank} /></ul> })
  const page = createRoute({ getParentRoute: () => root, path: "/import", component: () => <p>page</p> })
  const router = createRouter({ routeTree: root.addChildren([page]), history: createMemoryHistory({ initialEntries: ["/"] }) })
  render(<QueryClientProvider client={new QueryClient()}><RouterProvider router={router} /></QueryClientProvider>)
}

const nameOf = async () => (await screen.findByText(/./, { selector: "[data-row-name]" }))

describe("HomeArchiveRow", () => {
  it("names a verified archive by its crossing", async () => {
    renderHomeRow(verified())
    const name = await nameOf()
    expect(name).toHaveTextContent(/^web-portal · 25 Nov$/)
    expect(name).not.toHaveClass("font-mono")
    const row = name.closest("li") as HTMLElement
    expect(row).toHaveTextContent("npm · 1,284 packages · 214.6 MB · uploaded")
    expect(within(row).getByText("1,284", { selector: "b" })).toHaveClass("font-semibold")
    expect(within(row).getByText("214.6 MB", { selector: "b" })).toHaveClass("font-semibold")
    expect(within(row).getByRole("link", { name: "Import web-portal · 25 Nov" })).toHaveAttribute("href", `/import?start=${encodeURIComponent(FOLDER_KEY)}`)
  })

  it("names an unverified one by its folder", async () => {
    for (const signature of ["not-checked", "unknown-key", "mismatch", undefined] as const) {
      // A project handed in for a row whose signature did not verify must not reach the screen.
      renderHomeRow({ ...verified({ signature }), crossing: signature === "mismatch" ? verified().crossing : undefined }, { project: "web-portal", sameDay: [] })
      const names = await screen.findAllByText("web-portal-2026-11-20/", { selector: "[data-row-name]" })
      expect(names.at(-1)).toHaveClass("font-mono")
      expect(screen.queryByText(/web-portal ·/)).not.toBeInTheDocument()
      cleanup()
    }
  })

  it("numbers a second crossing of the day", async () => {
    const first = new Date(2026, 10, 25, 9, 0).toISOString()
    const second = new Date(2026, 10, 25, 15, 30).toISOString()
    expect(crossingLabel("web-portal", first, [second, first])).toBe("web-portal · 25 Nov")
    expect(crossingLabel("web-portal", second, [second, first])).toBe("web-portal · 25 Nov · 2")
    expect(crossingLabel("web-portal", new Date(2025, 2, 14, 9, 0).toISOString(), [])).toBe("web-portal · 14 Mar 2025")
    renderHomeRow(verified({ modified: second }), { project: "web-portal", sameDay: [first, second] })
    expect(await nameOf()).toHaveTextContent(/^web-portal · 25 Nov · 2$/)
  })

  it("shows Compliant only when every check passes", async () => {
    renderHomeRow(verified())
    expect(await screen.findByRole("button", { name: "Compliant" })).toHaveAttribute("aria-expanded", "false")
    cleanup()
    for (const over of [{ declaredSize: 225_000_001 }, { files: files.slice(0, 2) }, { signature: "not-checked" as const }, { importable: false, reason: "the archive does not match its manifest" }, { declaredSize: undefined }]) {
      renderHomeRow(verified(over))
      await nameOf()
      expect(screen.queryByRole("button", { name: /Compliant/ })).not.toBeInTheDocument()
      cleanup()
    }
  })

  it("opens the four checks with Contents unticked", async () => {
    renderHomeRow(verified({ key: "packages/pip/data-pipeline-2026-11-24/packages_pip.tar.gz", ecosystem: "pip" }))
    const chip = await screen.findByRole("button", { name: "Compliant" })
    expect(screen.queryByText("3 checks passed")).not.toBeInTheDocument()
    fireEvent.click(chip)
    expect(chip).toHaveAttribute("aria-expanded", "true")
    const checks = screen.getByRole("list", { name: "3 checks passed" })
    expect(document.getElementById(chip.getAttribute("aria-controls") ?? "")).toContainElement(checks)
    const rows = within(checks).getAllByRole("listitem")
    expect(rows.map((r) => r.textContent)).toEqual([
      "Filesdata-pipeline-2026-11-24/ holds the archive, its manifest and its signature",
      "SignatureEd25519, by the key this side trusts",
      "Foldera pip manifest, in packages/pip/",
      "Contentssha256 and sha512, checked when the import starts",
    ])
    for (const r of rows.slice(0, 3)) expect(r.querySelector("svg.lucide-check")).not.toBeNull()
    expect(rows[3].querySelector("svg.lucide-check")).toBeNull()
    expect(rows[3].querySelector("svg.lucide-circle-dashed")).not.toBeNull()
  })

  it("draws a refused row with its reason and Open", async () => {
    renderHomeRow(verified({ importable: false, reason: "signed with a key this side does not trust", signature: "unknown-key", crossing: undefined, declaredSize: undefined }), { sameDay: [] })
    const name = await nameOf()
    const row = name.closest("li") as HTMLElement
    expect(row).toHaveClass("tinted-bad")
    // A tinted row keeps the width of the section's rule and of the cards around it.
    expect([...row.classList].filter((c) => /^-?m[xlr]-|^-m[xlr]?-/.test(c))).toEqual([])
    expect(row).toHaveTextContent("Refused")
    expect(row).toHaveTextContent("signed with a key this side does not trust")
    expect(within(row).getAllByRole("link")).toHaveLength(1)
    expect(within(row).getByRole("link", { name: "Open web-portal-2026-11-20/" })).toHaveAttribute("href", "/import")
    expect(within(row).queryByRole("button", { name: /Compliant/ })).not.toBeInTheDocument()
  })

  it("says Not checked yet with no chip", async () => {
    renderHomeRow(verified({ signature: "not-checked", crossing: undefined, declaredSize: undefined }), { sameDay: [] })
    const row = (await nameOf()).closest("li") as HTMLElement
    expect(row).toHaveTextContent("Not checked yet")
    expect(row).toHaveTextContent("npm · 214.6 MB · uploaded")
    expect(within(row).queryByRole("button", { name: /Compliant/ })).not.toBeInTheDocument()
    expect(within(row).getByRole("link", { name: "Import web-portal-2026-11-20/" })).toBeInTheDocument()
  })
})

describe("a refused archive's row", () => {
  it("drops Can be imported and lets the folder and the reason wrap whole", async () => {
    const reason = "archive sha256 aa1dd5b7c0e94f2a8d36b1c7e05f9a4d2b8c63e1f07a5d94c2b8e6f13a0d7c5b9 differs from the manifest's"
    renderRow(withLatest("refused"), imp("refused", [attempt("refused", [], {}, reason)]))
    const shown = await screen.findByText(reason)
    expect(screen.queryByText("Can be imported")).not.toBeInTheDocument()
    expect(shown.className).not.toMatch(/line-clamp/)
    expect(screen.getByText("2026-11-05-reports/").className).not.toMatch(/line-clamp/)
  })
})
