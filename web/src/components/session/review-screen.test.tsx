import { QueryClient, QueryClientProvider, onlineManager } from "@tanstack/react-query"
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { ProblemError } from "@/api/client"
import { checkReview, getProjectManifest, queueExport, type Analysis, type Candidate, type DependencyResult, type Export, type Project, type ReviewCheck } from "@/api/projects"
import { ReviewScreen } from "@/components/session/review-screen"

vi.mock("@/api/projects", async () => {
  const actual = await vi.importActual<typeof import("@/api/projects")>("@/api/projects")
  return { ...actual, queueExport: vi.fn(), getProjectManifest: vi.fn(), checkReview: vi.fn() }
})
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { children: ReactNode }) => <a href="/">{children}</a>,
  useNavigate: () => vi.fn(),
}))

const target = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "12.3.4" }
const published = "2025-03-31T14:00:00Z"

function candidate(version: string, overrides: Partial<Candidate> = {}): Candidate {
  return { version, vector: [0, 0, 0, 0, 0], cves: [], signals: [], key: true, resolved: true, leavesLine: false, published, ...overrides }
}
const cve = (id: string, severity: string, pkg: string, fixedIn?: string) => ({ id, severity, package: pkg, ...(fixedIn === undefined ? {} : { fixedIn }) })
const vectorOf = (cves: { severity: string }[]) =>
  ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"].map((s) => cves.filter((c) => c.severity === s).length)

function update(name: string, current: string, to: string, cves: DependencyResult["cves"]): DependencyResult {
  return { name, current, best: to, vector: vectorOf(cves), cves, candidates: [candidate(to)] }
}
function withoutFix(name: string, current: string, cves: DependencyResult["cves"]): DependencyResult {
  return { name, current, vector: vectorOf(cves), cves, candidates: [] }
}
function jumper(name: string, current: string, jump: string, familyName?: string): DependencyResult {
  return { name, current, jump, ...(familyName ? { family: familyName } : {}), vector: [0, 0, 0, 0, 0], cves: [], candidates: [candidate(jump, { leavesLine: true })] }
}
function unchanged(name: string): DependencyResult {
  return { name, current: "1.0.0", vector: [0, 0, 0, 0, 0], cves: [], candidates: [] }
}

function analysisOf(id: string, dependencies: DependencyResult[], families?: { name: string; members: string[] }[]): Analysis {
  const before = dependencies.reduce((t, d) => t.map((n, i) => n + (d.vector[i] ?? 0)), [0, 0, 0, 0, 0])
  return {
    id, projectId: "demo", state: "done", createdAt: "2026-11-24T10:15:00Z",
    result: { target, before, dependencies, warnings: [], ...(families ? { families } : {}) },
  } as Analysis
}
const projectOf = (analysis: Analysis, exports: Export[] = []) =>
  ({ id: "demo", name: "kiosk-ui", target, createdAt: "2026-11-24T10:14:00Z", analyses: [analysis], exports }) as unknown as Project

// One reason missing: html-minifier keeps a CVE that no version fixes; lodash and express update; esbuild keeps its major.
const oneMissing = analysisOf("20261124T101500Z", [
  withoutFix("html-minifier", "4.0.0", [cve("CVE-2022-37620", "HIGH", "html-minifier@4.0.0", "")]),
  update("lodash", "4.17.20", "4.17.21", [cve("CVE-2021-23337", "HIGH", "lodash@4.17.20", "4.17.21"), cve("CVE-2020-8203", "HIGH", "lodash@4.17.20", "4.17.19")]),
  update("express", "4.18.2", "4.21.2", [cve("CVE-2024-29041", "MEDIUM", "express@4.18.2", "4.19.2, 5.0.0")]),
  {
    ...jumper("esbuild", "0.21.5", "0.25.12"),
    vector: [0, 0, 1, 0, 0],
    cves: [cve("GHSA-67mh-4wv8-2f99", "MEDIUM", "esbuild@0.21.5", "0.25.0")],
  },
  unchanged("left-pad"),
])

// The worst case: 15 major jumps in 3 families, 15 CVEs with no fix in 5 packages, a long scoped name and version.
const members = {
  "react 19": [["react", "18.3.1", "19.2.0"], ["react-dom", "18.3.1", "19.2.0"], ["@types/react", "18.3.12", "19.2.2"], ["@types/react-dom", "18.3.1", "19.2.2"], ["react-router-dom", "6.30.1", "7.9.4"], ["@testing-library/react", "15.0.7", "16.3.0"], ["react-redux", "8.1.3", "9.2.0"]],
  "eslint 9": [["eslint", "8.57.1", "9.38.0"], ["eslint-plugin-react-hooks", "4.6.2", "5.2.0"], ["@typescript-eslint/parser", "7.18.0", "8.46.1"], ["@typescript-eslint/eslint-plugin", "7.18.0", "8.46.1"], ["eslint-config-prettier", "9.1.0", "10.1.8"]],
  "vite 7": [["vite", "5.4.20", "7.1.12"], ["@vitejs/plugin-react", "4.7.0", "5.1.0"], ["vitest", "2.1.9", "4.0.8"]],
} as Record<string, [string, string, string][]>
const angularCves = [cve("CVE-2024-21490", "HIGH", "angular@1.8.3", ""), ...Array.from({ length: 10 }, (_, i) => cve(`CVE-2025-${4690 + i}`, "MEDIUM", "angular@1.8.3", ""))]
const babel = "@babel/plugin-transform-async-generator-functions"
const worst = analysisOf(
  "20261124T111500Z",
  [
    ...Object.entries(members).flatMap(([familyName, list]) => list.map(([name, from, to]) => jumper(name, from, to, familyName))),
    withoutFix("angular", "1.8.3", angularCves),
    withoutFix("html-minifier", "4.0.0", [cve("CVE-2022-37620", "HIGH", "html-minifier@4.0.0", "")]),
    withoutFix("lodash.template", "4.5.0", [cve("CVE-2021-23337", "HIGH", "lodash.template@4.5.0", "")]),
    withoutFix(babel, "1.0.0-beta.12+build.345", [cve("GHSA-2fx7-6rpj-5w4c", "HIGH", `${babel}@1.0.0-beta.12+build.345`, "")]),
    withoutFix("request", "2.88.2", [cve("CVE-2023-28155", "MEDIUM", "request@2.88.2", "")]),
    update("lodash", "4.17.20", "4.17.21", [cve("CVE-2021-23337", "HIGH", "lodash@4.17.20", "4.17.21")]),
    ...Array.from({ length: 5 }, (_, i) => unchanged(`unchanged-${i + 1}`)),
  ],
  Object.entries(members).map(([name, list]) => ({ name, members: list.map(([n]) => n).sort() })),
)
const worstSelection = Object.fromEntries(Object.values(members).flat().map(([name, , to]) => [name, [to]]))
const worstReasons = {
  "major-jump:react 19": "Moved to React 19 in branch react-19, all tests green",
  "major-jump:eslint 9": "Flat config done in PR #412, lint passes on main",
  "major-jump:vite 7": "CI and every dev machine run Node 22; Vite 7 builds the app",
  "cve-without-fix:html-minifier": "Dev dependency, runs at build time on our own HTML",
  "cve-without-fix:lodash.template": "Templates are our own files, never user input",
}
// The three reasons the worst case still waits for, so it reads Ready to seal.
const lastReasons = {
  "cve-without-fix:angular": "Pinned by the legacy kiosk, removed in Q3",
  [`cve-without-fix:${babel}`]: "Build only, never in the bundle",
  "cve-without-fix:request": "Called once at deploy time against our own host",
}

function renderReview(analysis: Analysis, storage: { selection?: object; reasons?: object; exports?: Export[] } = {}) {
  if (storage.selection) sessionStorage.setItem(`sealift:selection:${analysis.id}`, JSON.stringify(storage.selection))
  if (storage.reasons) sessionStorage.setItem(`sealift:reasons:${analysis.id}`, JSON.stringify(storage.reasons))
  const onNavigateStep = vi.fn()
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  const on = (exports?: Export[]) => (
    <QueryClientProvider client={client}>
      <ReviewScreen project={projectOf(analysis, exports)} analysis={analysis} onNavigateStep={onNavigateStep} />
    </QueryClientProvider>
  )
  const view = render(on(storage.exports))
  // The project as it reads again later, the analysis unchanged.
  return { onNavigateStep, exportsRead: (exports: Export[]) => view.rerender(on(exports)) }
}

const seal = () => screen.getByRole("button", { name: "Seal" })
const precedes = (a: Node, b: Node) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0
const terms = (name: string) => screen.queryAllByRole("button", { name })

beforeEach(() => {
  sessionStorage.clear()
  vi.mocked(queueExport).mockReset()
  vi.mocked(getProjectManifest).mockReset().mockResolvedValue(JSON.stringify({ name: "kiosk-ui", dependencies: {} }))
  vi.mocked(checkReview).mockReset().mockResolvedValue(checked())
})

function checked(more: Partial<ReviewCheck> = {}): ReviewCheck {
  return { ready: true, needs: [], refusals: [], reasonProblems: [], signed: { added: [], moves: [], peers: [] }, ...more }
}

describe("a review without a dependency the registry lacks", () => {
  const xlsx = { name: "xlsx", version: "0.20.3", registry: "registry.npmjs.org", direct: true }
  const leftOut = (() => {
    const analysis = analysisOf("20261202T101500Z", [update("lodash", "4.17.20", "4.17.21", [cve("CVE-2021-23337", "HIGH", "lodash@4.17.20", "4.17.21")])])
    return { ...analysis, result: { ...analysis.result, without: [xlsx] } } as Analysis
  })()
  const need = (covered: boolean) => ({ kind: "missing", dependencies: ["xlsx"], version: "0.20.3", covered })
  // The server words a missing reason as internal/jobs does.
  const waits = checked({ ready: false, needs: [need(false)] })
  const answered = (req: { reasons?: { kind: string; dependencies: string[]; text: string }[] }) =>
    req.reasons?.some((r) => r.kind === "missing" && r.dependencies[0] === "xlsx") ? checked({ needs: [need(true)] }) : waits

  it("shows the band first and keeps Seal disabled with what opens it", async () => {
    vi.mocked(checkReview).mockResolvedValue(waits)
    renderReview(leftOut)
    const band = await screen.findByRole("group", { name: /^Not in this archive/ })
    expect(within(band).getByText("Not on registry.npmjs.org")).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1, name: "One thing needs you" })).toBeInTheDocument()
    const groups = document.querySelector("[data-group]")
    expect(groups && precedes(band, groups)).toBe(true)
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Opens once xlsx has a reason.")
  })

  it("shows the band from the server's check and keeps Seal disabled until the check is ready", async () => {
    let answer: (check: ReviewCheck) => void = () => undefined
    vi.mocked(checkReview).mockImplementation(() => new Promise((resolve) => (answer = resolve)))
    renderReview(analysisOf("20261202T111500Z", [update("lodash", "4.17.20", "4.17.21", [cve("CVE-2021-23337", "HIGH", "lodash@4.17.20", "4.17.21")])]))
    await waitFor(() => expect(checkReview).toHaveBeenCalled())
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(screen.queryByRole("group", { name: /^Not in this archive/ })).not.toBeInTheDocument()
    answer(checked())
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    expect(screen.getByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
  })

  it("opens Decide with the fact and records the reason", async () => {
    vi.mocked(checkReview).mockImplementation(async (_p, _a, req) => answered(req))
    renderReview(leftOut)
    fireEvent.click(await screen.findByRole("button", { name: "Decide xlsx" }))
    const panel = await screen.findByRole("dialog")
    expect(within(panel).getByText("xlsx 0.20.3 is not on registry.npmjs.org. The archive does not carry it.")).toBeInTheDocument()
    expect(within(panel).getByText("Not in this archive")).toBeInTheDocument()
    for (const label of ["Release", "Newest version", "Publisher"]) expect(within(panel).queryByText(label)).not.toBeInTheDocument()
    expect(within(panel).queryByText(/leave out/i)).not.toBeInTheDocument()
    fireEvent.change(within(panel).getByRole("textbox"), { target: { value: "Carried on the vendor's key." } })
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    expect(vi.mocked(checkReview).mock.calls.at(-1)![2].reasons).toContainEqual({ kind: "missing", dependencies: ["xlsx"], text: "Carried on the vendor's key." })
    vi.mocked(queueExport).mockResolvedValue({ id: "e1" } as Export)
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].reasons).toContainEqual({ kind: "missing", dependencies: ["xlsx"], text: "Carried on the vendor's key." })
  })

  it("locks Seal again while the check of a changed reason is on its way", async () => {
    vi.mocked(checkReview).mockImplementation(async (_p, _a, req) => answered(req))
    renderReview(leftOut, { reasons: { "missing:xlsx": "Carried on the vendor's key." } })
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    // The previous answer, ready, stays on screen while the next one is asked.
    let answer = () => {}
    vi.mocked(checkReview).mockImplementation((_p, _a, req) => new Promise((resolve) => (answer = () => resolve(answered(req)))))
    const asked = vi.mocked(checkReview).mock.calls.length
    fireEvent.click(screen.getByRole("button", { name: "Change xlsx" }))
    const panel = await screen.findByRole("dialog")
    fireEvent.change(within(panel).getByRole("textbox"), { target: { value: "Sent apart on the next crossing." } })
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(checkReview).toHaveBeenCalledTimes(asked + 1))
    expect(screen.getByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Checking the review.")
    answer()
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
  })

  it("keeps Seal locked while the check of a changed reason waits for the network", async () => {
    vi.mocked(checkReview).mockImplementation(async (_p, _a, req) => answered(req))
    renderReview(leftOut, { reasons: { "missing:xlsx": "Carried on the vendor's key." } })
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    const asked = vi.mocked(checkReview).mock.calls.length
    onlineManager.setOnline(false)
    try {
      fireEvent.click(screen.getByRole("button", { name: "Change xlsx" }))
      const panel = await screen.findByRole("dialog")
      fireEvent.change(within(panel).getByRole("textbox"), { target: { value: "Sent apart on the next crossing." } })
      fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
      // Past the page's 250 ms settle, the next check waits for the network with the ready answer kept.
      await act(() => new Promise((done) => setTimeout(done, 600)))
      expect(checkReview).toHaveBeenCalledTimes(asked)
      expect(seal()).toHaveAttribute("aria-disabled", "true")
      expect(seal()).toHaveAccessibleDescription("Checking the review.")
    } finally {
      onlineManager.setOnline(true)
    }
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
  })
})

describe("ReviewScreen", () => {
  it("titles what needs you with the known CVEs before and after", () => {
    renderReview(oneMissing)
    expect(screen.getByRole("heading", { level: 1, name: "One thing needs you" })).toBeInTheDocument()
    const known = screen.getByText("Known CVEs", { selector: "[data-known-cves] *" }).closest("[data-known-cves]") as HTMLElement
    // 5 before; the proposal fixes lodash's two and express's one, so html-minifier's and esbuild's stay.
    expect(known).toHaveTextContent("Known CVEs 5 to 2")
    expect(screen.queryByText(/Review the proposal/)).toBeNull()
  })

  it("counts every thing that needs you", () => {
    renderReview(worst, { selection: worstSelection, reasons: worstReasons })
    expect(screen.getByRole("heading", { level: 1, name: "3 things need you" })).toBeInTheDocument()
  })

  it("opens a group in place with its version changes", () => {
    renderReview(oneMissing)
    const updated = screen.getByRole("button", { name: /^2 packages updated/ })
    expect(updated).toHaveAttribute("aria-expanded", "false")
    expect(updated).toHaveTextContent("3 known CVEs fixed")
    expect(within(updated).getByText("3", { selector: ".figure" })).toBeInTheDocument()
    expect(screen.queryByText("lodash", { selector: "td *, td" })).toBeNull()
    fireEvent.click(updated)
    expect(updated).toHaveAttribute("aria-expanded", "true")
    const row = screen.getByText("lodash", { selector: "td *, td" }).closest("tr") as HTMLElement
    const change = within(row).getByText("4.17.20").closest("[data-version-change]") as HTMLElement
    expect(change).toHaveTextContent("4.17.20 to 4.17.21")
    expect(within(change).getByText("21", { selector: "strong" })).toBeInTheDocument()
    expect(within(row).getByText("2 high")).toBeInTheDocument()
    expect(within(row).getByText(/year|month|day/)).toBeInTheDocument()

    const expressRow = screen.getByText("express", { selector: "td *, td" }).closest("tr") as HTMLElement
    expect(within(expressRow).getByText("21.2", { selector: "strong" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /^1 package kept on their major/ })).toHaveAttribute("aria-expanded", "false")
    expect(screen.getByRole("button", { name: /^1 package unchanged/ })).toBeInTheDocument()
  })

  it("keeps Seal disabled and names every package that waits", () => {
    renderReview(worst, { selection: worstSelection, reasons: worstReasons })
    const cause = screen.getByText(`Opens once angular, ${babel} and request have a reason.`)
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription(cause.textContent ?? "")
    expect(precedes(cause, seal())).toBe(true)
    fireEvent.click(seal())
    expect(queueExport).not.toHaveBeenCalled()
  })

  it("names one package that waits in the singular", () => {
    renderReview(oneMissing)
    expect(screen.getByText("Opens once html-minifier has a reason.")).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })

  it("seals once every reason is written and moves on to the Seal step", async () => {
    vi.mocked(queueExport).mockResolvedValue({ id: "x", projectId: "demo", analysisId: oneMissing.id, state: "queued", createdAt: "" } as Export)
    const { onNavigateStep } = renderReview(oneMissing, { reasons: { "cve-without-fix:html-minifier": "build tool, never shipped" } })
    expect(screen.queryByText(/^Opens once/)).toBeNull()
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(onNavigateStep).toHaveBeenCalledWith("export"))
    expect(vi.mocked(queueExport).mock.calls[0][2]).toEqual({
      selection: { lodash: ["4.17.21"], express: ["4.21.2"] },
      includeProject: false,
      reasons: [{ kind: "cve-without-fix", dependencies: ["html-minifier"], text: "build tool, never shipped" }],
    })
  })

  // lodash moves as proposed and express stays at 4.18.2 by hand, where the proposal takes it to 4.21.2.
  const cancelled = { id: "20261124T102000Z", projectId: "demo", analysisId: oneMissing.id, state: "cancelled", createdAt: "2026-11-24T10:20:00Z", selection: { lodash: ["4.17.21"] } } as Export
  const minifier = { "cve-without-fix:html-minifier": "build tool, never shipped" }

  it("opens on the picks a cancelled export was asked for after a reload, and seals them again", async () => {
    vi.mocked(queueExport).mockResolvedValue({ id: "x", projectId: "demo", analysisId: oneMissing.id, state: "queued", createdAt: "" } as Export)
    renderReview(oneMissing, { reasons: minifier, exports: [cancelled] })
    expect(screen.getByText("Not checked together")).toBeInTheDocument()
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].selection).toEqual({ lodash: ["4.17.21"] })
  })

  it("opens on the cancelled export's picks over the proposal this tab opened Review on before the cancel", async () => {
    vi.mocked(queueExport).mockResolvedValue({ id: "x", projectId: "demo", analysisId: oneMissing.id, state: "queued", createdAt: "" } as Export)
    renderReview(oneMissing, { reasons: minifier })
    await waitFor(() => expect(JSON.parse(sessionStorage.getItem(`sealift:selection:${oneMissing.id}`) ?? "{}")).toEqual({ lodash: ["4.17.21"], express: ["4.21.2"] }))
    cleanup()
    renderReview(oneMissing, { exports: [cancelled] })
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].selection).toEqual({ lodash: ["4.17.21"] })
  })

  it("opens on the picks an interrupted export was asked for, as Start again seals them", async () => {
    vi.mocked(queueExport).mockResolvedValue({ id: "x", projectId: "demo", analysisId: oneMissing.id, state: "queued", createdAt: "" } as Export)
    renderReview(oneMissing, { reasons: minifier, exports: [{ ...cancelled, state: "interrupted" }] })
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].selection).toEqual({ lodash: ["4.17.21"] })
  })

  it("takes the cancelled export's picks when its record arrives after Review opened on it queued", async () => {
    vi.mocked(queueExport).mockResolvedValue({ id: "x", projectId: "demo", analysisId: oneMissing.id, state: "queued", createdAt: "" } as Export)
    const { exportsRead } = renderReview(oneMissing, { reasons: minifier, exports: [{ ...cancelled, state: "queued", selection: undefined }] })
    await waitFor(() => expect(JSON.parse(sessionStorage.getItem(`sealift:selection:${oneMissing.id}`) ?? "{}")).toEqual({ lodash: ["4.17.21"], express: ["4.21.2"] }))
    exportsRead([cancelled])
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].selection).toEqual({ lodash: ["4.17.21"] })
  })

  it("offers no Jump where none was recorded", () => {
    // What sealift 0.7.0 wrote: no jump, no family, no families, CVEs without their package or fix.
    const old = analysisOf("20261001T101500Z", [
      { name: "angular", current: "1.8.3", vector: [0, 1, 0, 0, 0], cves: [{ id: "CVE-2024-21490", severity: "HIGH" }], candidates: [candidate("2.0.0", { leavesLine: true })] },
      { name: "chalk", current: "4.1.2", vector: [0, 0, 0, 0, 0], cves: [], candidates: [candidate("5.3.0", { leavesLine: true })] },
      update("lodash", "4.17.20", "4.17.21", [{ id: "CVE-2021-23337", severity: "HIGH" }]),
    ])
    renderReview(old)
    expect(screen.queryAllByRole("button", { name: /^Jump/ })).toEqual([])
    expect(screen.queryByRole("button", { name: /kept on their major/ })).toBeNull()
    fireEvent.click(screen.getByRole("button", { name: /packages? unchanged/ }))
    fireEvent.click(screen.getByRole("button", { name: /packages? updated/ }))
    expect(screen.queryAllByRole("button", { name: /^Jump/ })).toEqual([])
    expect(screen.getByText("angular", { selector: "[data-reason-name]" })).toBeInTheDocument()
    expect(screen.getByText("fix not recorded")).toBeInTheDocument()
    expect(screen.getByText("chalk", { selector: "td *, td" })).toBeInTheDocument()
  })

  it("puts one info button per term at its first place", () => {
    renderReview(worst, { selection: worstSelection, reasons: worstReasons })
    const jumpsBand = screen.getByRole("group", { name: /major jumps/ })
    const cveBand = screen.getByRole("group", { name: /known CVEs with no fixed version/ })
    expect(terms("What a CVE is")).toHaveLength(1)
    expect(cveBand).toContainElement(terms("What a CVE is")[0])
    expect(terms("What a major jump is")).toHaveLength(1)
    expect(jumpsBand).toContainElement(terms("What a major jump is")[0])
    expect(terms("What a severity is")).toHaveLength(1)
    expect(screen.getByText("angular", { selector: "[data-reason-name]" }).closest("[data-reason-row]")).toContainElement(terms("What a severity is")[0])
    expect(screen.getByRole("button", { name: /^1 package updated/ })).toHaveTextContent("1 known CVE fixed")
    fireEvent.click(screen.getByRole("button", { name: /^1 package updated/ }))
    expect(terms("What a CVE is")).toHaveLength(1)
    expect(terms("What a severity is")).toHaveLength(1)
    expect(terms("What a major jump is")).toHaveLength(1)
  })

  it("puts the info buttons on the title and the kept row while a jump's reason waits", () => {
    const calm = analysisOf("20261124T121500Z", oneMissing.result!.dependencies.filter((d) => d.name !== "html-minifier"))
    renderReview(calm, { selection: { esbuild: ["0.25.12"] } })
    expect(screen.queryByRole("group", { name: /known CVEs/ })).toBeNull()
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("One thing needs you")
    expect(terms("What a CVE is")).toHaveLength(1)
    expect(screen.getByText("Known CVEs", { selector: "[data-known-cves] *" }).closest("[data-known-cves]")).toContainElement(terms("What a CVE is")[0])
    expect(terms("What a severity is")).toHaveLength(0)
    fireEvent.click(screen.getByRole("button", { name: /^2 packages updated/ }))
    expect(terms("What a severity is")).toHaveLength(1)
    const lodashRow = screen.getByText("lodash", { selector: "td *, td" }).closest("tr") as HTMLElement
    expect(lodashRow).toContainElement(terms("What a severity is")[0])
    expect(terms("What a CVE is")).toHaveLength(1)
  })

  it("reads Ready to seal once every reason is written", async () => {
    renderReview(worst, { selection: worstSelection, reasons: { ...worstReasons, ...lastReasons, "cve-without-fix:request": "   " } })
    expect(screen.getByRole("heading", { level: 1, name: "One thing needs you" })).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Known CVEs" })).toBeNull()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    cleanup()
    renderReview(worst, { selection: worstSelection, reasons: { ...worstReasons, ...lastReasons } })
    expect(screen.getByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
    expect(screen.getByText(/direct dependencies/)).toHaveTextContent("26 direct dependencies")
    const head = screen.getByRole("region", { name: "Known CVEs" })
    // 15 kept by the five packages with no fix, plus lodash's one, before; lodash's update fixes its one.
    expect(head.querySelector("[data-total]")).toHaveTextContent("16 to 15")
    // The families' jumps depart from the proposal, so the after figure sums each package's own scan.
    expect(screen.getByText("Not checked together")).toBeInTheDocument()
    expect(screen.queryByText(/^Opens once/)).toBeNull()
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
  })

  it("does not title Ready to seal when a reason is the only change", () => {
    const alone = analysisOf("20261124T121500Z", [withoutFix("request", "2.88.2", [cve("CVE-2023-28155", "MEDIUM", "request@2.88.2", "")])])
    renderReview(alone, { reasons: { "cve-without-fix:request": "Called once at deploy time against our own host" } })
    expect(screen.queryByRole("heading", { level: 1, name: "Ready to seal" })).toBeNull()
    expect(screen.getByRole("heading", { level: 1, name: "Nothing to seal" })).toBeInTheDocument()
    expect(screen.getByText("Opens once a package changes version.")).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })

  it("keeps the severity explanation off Ready's package rows", () => {
    // No reason is needed, so no reason row holds the severity's explanation and only Ready's head may.
    const updatesOnly = analysisOf("20261124T131500Z", [
      update("lodash", "4.17.20", "4.17.21", [cve("CVE-2021-23337", "HIGH", "lodash@4.17.20", "4.17.21")]),
      unchanged("left-pad"),
    ])
    renderReview(updatesOnly)
    expect(screen.getByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
    for (const group of [/^1 package updated/, /unchanged/]) {
      const toggle = screen.queryByRole("button", { name: group })
      if (toggle && toggle.getAttribute("aria-expanded") !== "true") fireEvent.click(toggle)
    }
    expect(terms("What a severity is")).toHaveLength(1)
    for (const row of document.querySelectorAll("[data-group]")) expect(within(row as HTMLElement).queryByRole("button", { name: "What a severity is" })).toBeNull()
  })

  it("names a hand-made selection's after figure as not checked together", () => {
    const ready = { ...oneMissing, result: { ...oneMissing.result!, after: [0, 1, 1, 0, 0] } } as Analysis
    renderReview(ready, { reasons: { "cve-without-fix:html-minifier": "build tool, never shipped" } })
    expect(screen.queryByText("Not checked together")).toBeNull()
    cleanup()
    sessionStorage.clear()
    renderReview(ready, { selection: { express: [] }, reasons: { "cve-without-fix:html-minifier": "build tool, never shipped" } })
    expect(screen.getByText("Not checked together")).toBeInTheDocument()
    // express keeps its medium: each package's own scan, summed.
    expect(screen.getByRole("region", { name: "Known CVEs" }).querySelector("[data-total]")).toHaveTextContent("5 to 3")
  })

  it("places each info button once on Ready", () => {
    renderReview(oneMissing, { reasons: { "cve-without-fix:html-minifier": "build tool, never shipped" } })
    const head = screen.getByRole("region", { name: "Known CVEs" })
    expect(terms("What a CVE is")).toHaveLength(1)
    expect(head).toContainElement(terms("What a CVE is")[0])
    expect(terms("What a severity is")).toHaveLength(1)
    expect(head).toContainElement(terms("What a severity is")[0])
    expect(terms("What a major jump is")).toHaveLength(1)
    expect(screen.getByRole("button", { name: /kept on their major/ }).closest("[data-group]")).toContainElement(terms("What a major jump is")[0])
    for (const group of [/^2 packages updated/, /kept on their major/, /unchanged/]) fireEvent.click(screen.getByRole("button", { name: group }))
    expect(terms("What a CVE is")).toHaveLength(1)
    expect(terms("What a severity is")).toHaveLength(1)
    expect(terms("What a major jump is")).toHaveLength(1)
    cleanup()
    renderReview(worst, { selection: worstSelection, reasons: { ...worstReasons, ...lastReasons } })
    expect(terms("What a CVE is")).toHaveLength(1)
    expect(terms("What a severity is")).toHaveLength(1)
    expect(screen.getByRole("region", { name: "Known CVEs" })).toContainElement(terms("What a severity is")[0])
    expect(terms("What a major jump is")).toHaveLength(1)
    expect(screen.getByRole("group", { name: /major jumps/ })).toContainElement(terms("What a major jump is")[0])
  })

  it("shows each reason as it will be signed, with Change", () => {
    const reasons = { ...worstReasons, ...lastReasons }
    renderReview(worst, { selection: worstSelection, reasons })
    expect(screen.getAllByText(/./, { selector: "[data-reason-name]" })).toHaveLength(Object.keys(reasons).length)
    for (const [key, text] of Object.entries(reasons)) {
      const label = key.slice(key.indexOf(":") + 1)
      const row = screen.getByText(label, { selector: "[data-reason-name]" }).closest("[data-reason-row]") as HTMLElement
      expect(within(row).getByText(`“${text.trim()}”`)).toBeInTheDocument()
      expect(within(row).getByRole("button", { name: `Change ${label}` })).toBeInTheDocument()
    }
  })

  it("reopens the panel from Change", () => {
    renderReview(worst, { selection: worstSelection, reasons: { ...worstReasons, ...lastReasons } })
    fireEvent.click(screen.getByRole("button", { name: "Change html-minifier" }))
    expect(within(screen.getByRole("dialog")).getByRole("textbox")).toHaveValue(worstReasons["cve-without-fix:html-minifier"])
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Close" }))
    fireEvent.click(screen.getByRole("button", { name: "Change vite 7" }))
    expect(within(screen.getByRole("dialog")).getByRole("textbox")).toHaveValue(worstReasons["major-jump:vite 7"])
  })

  it("sends the reasons shown, word for word", async () => {
    vi.mocked(queueExport).mockResolvedValue({ id: "x", projectId: "demo", analysisId: worst.id, state: "queued", createdAt: "" } as Export)
    const spaced = { ...worstReasons, ...lastReasons, "cve-without-fix:angular": "  Pinned by the legacy kiosk;  removed in Q3   " }
    renderReview(worst, { selection: worstSelection, reasons: spaced })
    const shown = screen.getAllByText(/^“.*”$/).map((node) => (node.textContent ?? "").slice(1, -1))
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    const sent = vi.mocked(queueExport).mock.calls[0][2].reasons ?? []
    expect(sent.map((reason) => reason.text).sort()).toEqual(shown.sort())
    expect(sent.find((reason) => reason.dependencies.includes("angular"))?.text).toBe("Pinned by the legacy kiosk;  removed in Q3")
  })
})

describe("the Review step bar on an earlier crossing", () => {
  it("follows the crossing on screen, not a later cancelled analysis", () => {
    const shown = analysisOf("20261124T101500Z", [unchanged("left-pad")])
    const later = { ...shown, id: "20261125T090000Z", state: "cancelled", createdAt: "2026-11-25T09:00:00Z", result: undefined } as Analysis
    render(
      <QueryClientProvider client={new QueryClient()}>
        <ReviewScreen project={{ ...projectOf(shown), analyses: [shown, later] } as Project} analysis={shown} onNavigateStep={vi.fn()} />
      </QueryClientProvider>,
    )
    expect(within(screen.getByRole("navigation", { name: "Session steps" })).queryByText(", cancelled")).toBeNull()
  })
})

describe("the update Review while the instance prepares its tools", () => {
  const WAIT = "This instance is still preparing its tools"
  // The body the export's own check writes while the start still prepares Trivy.
  const preparing = () => new ProblemError(409, { type: "tools-missing", title: "tools not ready", status: 409, detail: "the start has not prepared every tool yet; missing lists what it waits for", missing: ["trivy"] })
  const plain = () => analysisOf("20261202T111500Z", [update("lodash", "4.17.20", "4.17.21", [cve("CVE-2021-23337", "HIGH", "lodash@4.17.20", "4.17.21")])])

  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    Element.prototype.scrollIntoView = vi.fn()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it("titles the wait, names what it waits for and keeps Seal disabled", async () => {
    vi.mocked(checkReview).mockRejectedValue(preparing())
    renderReview(plain())
    expect(await screen.findByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(screen.queryByText("Ready to seal")).not.toBeInTheDocument()
    expect(screen.getByRole("alert")).toHaveTextContent("Waiting for Trivy.")
    expect(screen.queryByText(/tools not ready|missing lists/)).not.toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Follow their preparation on Home" })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Opens once its tools are ready.")
  })

  it("asks again every 5 seconds and opens on the next answer", async () => {
    vi.mocked(checkReview).mockRejectedValue(preparing())
    renderReview(plain())
    await screen.findByRole("heading", { level: 1, name: WAIT })
    const asked = vi.mocked(checkReview).mock.calls.length
    await vi.advanceTimersByTimeAsync(4_000)
    expect(checkReview).toHaveBeenCalledTimes(asked)
    vi.mocked(checkReview).mockResolvedValue(checked())
    await vi.advanceTimersByTimeAsync(1_000)
    expect(await screen.findByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("enters the wait when Seal meets the tools being prepared", async () => {
    renderReview(plain())
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    vi.mocked(queueExport).mockRejectedValue(preparing())
    vi.mocked(checkReview).mockRejectedValue(preparing())
    fireEvent.click(seal())
    expect(await screen.findByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })
})

describe("a review whose update brings signalled packages", () => {
  const colord = {
    name: "colord",
    version: "2.9.4",
    direct: true,
    published: "2026-11-29T09:00:00Z",
    dates: ["2021-03-02"],
    signals: [{ kind: "new-publisher" as const, seen: "2026-12-02", source: { kind: "registry", host: "registry.npmjs.org" }, facts: { publisher: "colord-release" } }],
  }
  const checkedOn = { day: "2026-12-02", registry: "registry.npmjs.org", osv: "api.osv.dev", lists: ["npm 2026-11-30"] }
  const signalled = (() => {
    const analysis = analysisOf("20261203T101500Z", [update("colord", "2.9.3", "2.9.4", [])])
    return { ...analysis, result: { ...analysis.result, signals: [colord], signalsChecked: checkedOn } } as Analysis
  })()
  const need = (covered: boolean) => ({ kind: "signal", dependencies: ["colord@2.9.4"], version: "2.9.4", covered })
  const answered = (req: { reasons?: { kind: string; dependencies: string[]; text: string }[] }) =>
    req.reasons?.some((r) => r.kind === "signal" && r.dependencies[0] === "colord@2.9.4")
      ? checked({ needs: [need(true)] })
      : checked({ ready: false, needs: [need(false)] })

  it("takes the band's needs from the server's check and keeps Seal disabled until it is ready", async () => {
    let answer: (check: ReviewCheck) => void = () => undefined
    vi.mocked(checkReview).mockImplementation(() => new Promise((resolve) => (answer = resolve)))
    renderReview(signalled)
    await waitFor(() => expect(checkReview).toHaveBeenCalled())
    // The record holds the signal; no band, and no Seal, until the server's check asks for it.
    expect(screen.queryByRole("group", { name: /signal/ })).not.toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Checking the review.")
    act(() => answer(answered({})))
    const band = await screen.findByRole("group", { name: /^1 signal in 1 package/ })
    expect(within(band).getByText("New publisher")).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1, name: "One thing needs you" })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Opens once 1 package has a reason.")

    // The check of the written reason is held: the reason alone opens nothing, the last answer's needs stand.
    let release = () => {}
    vi.mocked(checkReview).mockImplementation((_p, _a, req) => new Promise((resolve) => (release = () => resolve(answered(req)))))
    const asked = vi.mocked(checkReview).mock.calls.length
    fireEvent.click(within(band).getByRole("button", { name: "Decide colord" }))
    const panel = await screen.findByRole("dialog")
    fireEvent.change(within(panel).getByRole("textbox"), { target: { value: "The maintainers moved to a release account." } })
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(checkReview).toHaveBeenCalledTimes(asked + 1))
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Opens once 1 package has a reason.")
    act(() => release())
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    expect(vi.mocked(checkReview).mock.calls.at(-1)![2].reasons).toContainEqual({ kind: "signal", dependencies: ["colord@2.9.4"], text: "The maintainers moved to a release account." })
  })

  it("holds the project's version in the selection when Keep is recorded", async () => {
    vi.mocked(checkReview).mockImplementation(async (_p, _a, req) => answered(req))
    renderReview(signalled)
    const band = await screen.findByRole("group", { name: /^1 signal in 1 package/ })
    await waitFor(() => expect(vi.mocked(checkReview).mock.calls.at(-1)![2].selection).toEqual({ colord: ["2.9.4"] }))
    fireEvent.click(within(band).getByRole("button", { name: "Decide colord" }))
    const panel = await screen.findByRole("dialog")
    fireEvent.click(within(panel).getByRole("radio", { name: "Keep 2.9.3" }))
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    // An export's selection leaves out a dependency held at the project's version.
    await waitFor(() => expect(vi.mocked(checkReview).mock.calls.at(-1)![2].selection).toEqual({}))
  })

  it("shows the refusal first in Review", async () => {
    const refusal = "OSV malicious packages lists colord 2.9.4 as MAL-2026-1234"
    vi.mocked(checkReview).mockResolvedValue(checked({ ready: false, refusals: [refusal], needs: [need(false)] }))
    renderReview(signalled)
    const refused = await screen.findByRole("region", { name: "Refused" })
    expect(within(refused).getByText(refusal)).toBeInTheDocument()
    const band = screen.getByRole("group", { name: /^1 signal/ })
    expect(precedes(refused, band)).toBe(true)
    expect(screen.getByRole("heading", { level: 1, name: "2 things need you" })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })

  it("keeps the Review short of ready while a refusal alone stands", async () => {
    const refusal = "OSV malicious packages lists colord 2.9.4 as MAL-2026-1234"
    vi.mocked(checkReview).mockResolvedValue(checked({ ready: false, refusals: [refusal], needs: [need(true)] }))
    renderReview(signalled)
    await screen.findByRole("region", { name: "Refused" })
    expect(screen.getByRole("heading", { level: 1, name: "One thing needs you" })).toBeInTheDocument()
    expect(screen.queryByRole("heading", { level: 1, name: "Ready to seal" })).not.toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Known CVEs" })).not.toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })

  it("shows the old publisher note only for a result with no signals", () => {
    const note = "Published by a different account than the previous version"
    const noted = (extra: object) => {
      const dep = update("chalk", "5.3.0", "5.4.0", [])
      dep.candidates = [candidate("5.4.0", { signals: [{ name: "publisher-changed", evidence: note, blocking: false }] })]
      const analysis = analysisOf("20261203T111500Z", [dep])
      return { ...analysis, result: { ...analysis.result, ...extra } } as Analysis
    }
    renderReview(noted({}))
    fireEvent.click(screen.getByRole("button", { name: /packages? updated/ }))
    expect(screen.getByText(note)).toBeInTheDocument()
    cleanup()
    renderReview(noted({ signalsChecked: checkedOn }))
    fireEvent.click(screen.getByRole("button", { name: /packages? updated/ }))
    expect(screen.queryByText(note)).not.toBeInTheDocument()
  })
})

describe("an npm dependency's versions in place", () => {
  // express offers 4.19.2, which keeps a low CVE, 4.21.2, which fixes everything and is proposed, and 5.1.0 out of its major.
  const express: DependencyResult = {
    ...update("express", "4.18.2", "4.21.2", [cve("CVE-2024-29041", "MEDIUM", "express@4.18.2", "4.19.2, 5.0.0")]),
    jump: "5.1.0",
    candidates: [
      candidate("4.19.2", { vector: [0, 0, 0, 1, 0], cves: [cve("CVE-2024-43796", "LOW", "express@4.19.2", "4.20.0")] }),
      candidate("4.21.2"),
      candidate("5.1.0", { leavesLine: true }),
    ],
  }
  const choosing = analysisOf("20261205T101500Z", [express, update("lodash", "4.17.20", "4.17.21", [cve("CVE-2021-23337", "HIGH", "lodash@4.17.20", "4.17.21")])])
  const openVersions = (name: string) => {
    const toggle = screen.getByRole("button", { name: `Versions of ${name}` })
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "true")
    return screen.getByRole("radiogroup", { name: `Version of ${name}` })
  }
  const versionsOf = (name: string) => screen.getByRole("radiogroup", { name: `Version of ${name}` })
  const lastSelection = () => vi.mocked(checkReview).mock.calls.at(-1)?.[2].selection

  it("opens an npm row's versions in place", () => {
    renderReview(choosing)
    fireEvent.click(screen.getByRole("button", { name: /^2 packages updated/ }))
    const versions = openVersions("express")
    expect(within(versions).getByRole("radio", { name: "4.18.2, 1 medium, CVE-2024-29041, no date, Current" })).not.toBeChecked()
    expect(within(versions).getByRole("radio", { name: /^4\.21\.2, 0 known CVEs, .+, Proposed$/ })).toBeChecked()
    expect(within(versions).getByRole("radio", { name: /^4\.19\.2, 1 low, / })).not.toBeChecked()
    expect(within(versions).queryByRole("radio", { name: /^5\.1\.0/ })).toBeNull()
    expect(screen.getByRole("button", { name: "Jump express to 5.1.0" })).toBeDefined()
    expect(versions.closest("tr")?.previousElementSibling?.textContent).toMatch(/^express/)
  })

  it("selects a version of the line chosen in place", async () => {
    renderReview(choosing)
    fireEvent.click(screen.getByRole("button", { name: /^2 packages updated/ }))
    fireEvent.click(within(openVersions("express")).getByRole("radio", { name: /^4\.19\.2, / }))
    const row = screen.getByRole("row", { name: /^express/ })
    expect(within(row).getByText("Your choice")).toBeDefined()
    expect(row.querySelector("[data-version-change]")?.textContent).toMatch(/4\.18\.2\s*to\s*4\.19\.2/)
    expect(within(versionsOf("express")).getByRole("radio", { name: /^4\.19\.2, / })).toBeChecked()
    expect(screen.queryByRole("dialog")).toBeNull()
    expect(JSON.parse(sessionStorage.getItem("sealift:selection:20261205T101500Z") ?? "{}").express).toEqual(["4.19.2"])
    await waitFor(() => expect(lastSelection()).toEqual({ express: ["4.19.2"], lodash: ["4.17.21"] }))
    // The current version keeps express as it is: the row moves to kept on its major, its versions still open.
    fireEvent.click(within(versionsOf("express")).getByRole("radio", { name: /^4\.18\.2, / }))
    expect(screen.queryByText("Your choice")).toBeNull()
    expect(screen.getByRole("button", { name: /^1 package kept on their major/ })).toHaveAttribute("aria-expanded", "true")
    expect(within(versionsOf("express")).getByRole("radio", { name: /^4\.18\.2, / })).toBeChecked()
    await waitFor(() => expect(lastSelection()).toEqual({ lodash: ["4.17.21"] }))
  })

  it("shows an open kept row's Jump in its versions alone", () => {
    renderReview(choosing)
    fireEvent.click(screen.getByRole("button", { name: /^2 packages updated/ }))
    fireEvent.click(within(openVersions("express")).getByRole("radio", { name: /^4\.18\.2, / }))
    const jumps = () => screen.getAllByRole("button", { name: /^Jump express/ }).map((b) => b.getAttribute("aria-label") ?? b.textContent)
    expect(jumps()).toEqual(["Jump express to 5.1.0"])
    // Closing its only open row closes the group too: open it again to read the closed row.
    fireEvent.click(screen.getByRole("button", { name: "Versions of express" }))
    fireEvent.click(screen.getByRole("button", { name: /^1 package kept on their major/ }))
    expect(jumps()).toEqual(["Jump express"])
  })

  it("closes a group's open rows with it", () => {
    renderReview(choosing)
    const group = screen.getByRole("button", { name: /^2 packages updated/ })
    fireEvent.click(group)
    openVersions("express")
    fireEvent.click(group)
    expect(group).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(group)
    expect(screen.getByRole("button", { name: "Versions of express" })).toHaveAttribute("aria-expanded", "false")
    expect(screen.queryByRole("radiogroup", { name: "Version of express" })).toBeNull()
  })

  it("keeps a pick made after a cancel over the cancelled export's picks, after a reload", async () => {
    // The cancelled seal moved lodash alone: express stayed at 4.18.2.
    const cancelled = { id: "20261205T102000Z", projectId: "demo", analysisId: choosing.id, state: "cancelled", createdAt: "2026-12-05T10:20:00Z", selection: { lodash: ["4.17.21"] } } as Export
    vi.mocked(queueExport).mockResolvedValue({ id: "x", projectId: "demo", analysisId: choosing.id, state: "queued", createdAt: "" } as Export)
    renderReview(choosing, { exports: [cancelled] })
    fireEvent.click(screen.getByRole("button", { name: /^1 package kept on their major/ }))
    fireEvent.click(within(openVersions("express")).getByRole("radio", { name: /^4\.19\.2, / }))
    await waitFor(() => expect(lastSelection()).toEqual({ express: ["4.19.2"], lodash: ["4.17.21"] }))
    cleanup()
    renderReview(choosing, { exports: [cancelled] })
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].selection).toEqual({ express: ["4.19.2"], lodash: ["4.17.21"] })
  })

  it("keeps a pick made while an export was queued over the picks its cancelled record arrives with, after a reload", async () => {
    // Review stays open in another tab while the seal waits; that tab moves express to 4.19.2, then the seal is cancelled.
    const queued = { id: "20261205T102000Z", projectId: "demo", analysisId: choosing.id, state: "queued", createdAt: "2026-12-05T10:20:00Z" } as Export
    const cancelled = { ...queued, state: "cancelled", selection: { lodash: ["4.17.21"] } } as Export
    vi.mocked(queueExport).mockResolvedValue({ id: "x", projectId: "demo", analysisId: choosing.id, state: "queued", createdAt: "" } as Export)
    const { exportsRead } = renderReview(choosing, { exports: [queued] })
    fireEvent.click(screen.getByRole("button", { name: /^2 packages updated/ }))
    fireEvent.click(within(openVersions("express")).getByRole("radio", { name: /^4\.19\.2, / }))
    await waitFor(() => expect(lastSelection()).toEqual({ express: ["4.19.2"], lodash: ["4.17.21"] }))
    exportsRead([cancelled])
    cleanup()
    renderReview(choosing, { exports: [cancelled] })
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].selection).toEqual({ express: ["4.19.2"], lodash: ["4.17.21"] })
  })

  it("keeps the picks of a later stopped export when an earlier one reads as the latest again, after a reload", async () => {
    // The later seal is removed or skipped as unreadable, so the earlier record is the latest the project lists.
    const earlier = { id: "20261205T102000Z", projectId: "demo", analysisId: choosing.id, state: "cancelled", createdAt: "2026-12-05T10:20:00Z", selection: { lodash: ["4.17.21"] } } as Export
    const later = { ...earlier, id: "20261205T103000Z", state: "failed", createdAt: "2026-12-05T10:30:00Z", selection: { lodash: ["4.17.21"], express: ["4.19.2"] } } as Export
    vi.mocked(queueExport).mockResolvedValue({ id: "x", projectId: "demo", analysisId: choosing.id, state: "queued", createdAt: "" } as Export)
    const { exportsRead } = renderReview(choosing, { exports: [earlier] })
    exportsRead([earlier, later])
    await waitFor(() => expect(lastSelection()).toEqual({ express: ["4.19.2"], lodash: ["4.17.21"] }))
    cleanup()
    renderReview(choosing, { exports: [earlier] })
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].selection).toEqual({ express: ["4.19.2"], lodash: ["4.17.21"] })
  })

  it("lists no versions in the unchanged group", () => {
    renderReview(choosing)
    fireEvent.click(screen.getByRole("button", { name: /^2 packages updated/ }))
    // On its current version lodash has no jump to keep it on its major, so it moves to unchanged with its row open.
    fireEvent.click(within(openVersions("lodash")).getByRole("radio", { name: /^4\.17\.20, / }))
    expect(screen.getByRole("button", { name: /^1 package unchanged/ })).toHaveAttribute("aria-expanded", "true")
    expect(screen.getByRole("row", { name: /^lodash/ })).toBeDefined()
    expect(screen.queryByRole("radiogroup", { name: "Version of lodash" })).toBeNull()
    expect(screen.queryByRole("button", { name: "Versions of lodash" })).toBeNull()
  })
})
