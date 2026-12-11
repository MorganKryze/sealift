import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { ProblemError } from "@/api/client"
import { checkReview, getAnalysisLog, queueExport, type Analysis, type AnalysisResult, type ExportRequest, type Project, type ReasonNeed, type ReviewCheck } from "@/api/projects"
import { getInstance } from "@/api/settings"
import { AddReview } from "@/components/add/add-review"
import { AnalysisScreen } from "@/components/session/analysis-screen"
import { useJobEvents } from "@/hooks/use-job-events"
import { initialAnalysisEventsState } from "@/lib/analysisEvents"
import type { AddedPackage } from "@/lib/addReview"

// The analysis time and the database date read in UTC, whatever zone runs the test.
vi.hoisted(() => {
  ;(globalThis as unknown as { process: { env: Record<string, string> } }).process.env.TZ = "UTC"
})
vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => vi.fn(),
  Link: ({ children, to, search, ...rest }: { children: ReactNode; to: string; search?: Record<string, string> }) => (
    <a href={`${to}${search ? `?${new URLSearchParams(search)}` : ""}`} {...rest}>
      {children}
    </a>
  ),
}))
vi.mock("@/hooks/use-job-events", () => ({ useJobEvents: vi.fn() }))
vi.mock("@/api/settings", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/api/settings")>()), getInstance: vi.fn() }))
vi.mock("@/api/projects", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/projects")>()),
  queueExport: vi.fn(),
  checkReview: vi.fn(),
  getAnalysisLog: vi.fn(),
}))


const cve = (id: string, severity: string, pkg: string, fixedIn = "") => ({ id, severity, package: pkg, fixedIn })
const pkg = (name: string, version: string, cves: AddedPackage["cves"] = [], via?: string): AddedPackage => ({
  name,
  version,
  ...(via ? { via } : {}),
  published: "2022-03-24T10:00:00Z",
  publisher: { state: "named", name: name === "xlsx" ? "sheetjs" : "kossnocorp" },
  cves,
})
const dependency = (name: string, version: string, cves: AddedPackage["cves"] = []) => ({
  name,
  current: "",
  vector: [0, 0, 0, 0, 0],
  cves: [],
  candidates: [{ version, vector: [0, 0, 0, 0, 0], cves, signals: [], key: true, resolved: true, leavesLine: false, published: "2022-03-24T10:00:00Z" }],
})

const XLSX = [cve("CVE-2023-30533", "HIGH", "xlsx@0.18.5"), cve("CVE-2024-22363", "HIGH", "xlsx@0.18.5")]
const target = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "12.3.4" } as AnalysisResult["target"]

function reviewOf({ hidden = 8, alone = false, peer = false, xlsx = true, hiddenCve = false } = {}): { analysis: Analysis; result: AnalysisResult } {
  const packages = [
    ...(xlsx ? [pkg("xlsx", "0.18.5", XLSX)] : []),
    pkg("date-fns", "4.1.0"),
    ...(peer ? [pkg("react-quill", "2.0.0")] : []),
    ...Array.from({ length: hidden }, (_, i) => pkg(`dep-${String(i).padStart(2, "0")}`, "1.0.0", [], i < 3 ? "date-fns" : peer ? "react-quill" : "date-fns")),
    ...(hiddenCve ? [pkg("quill", "1.3.7", [cve("GHSA-4943-9vgg-gr5r", "MEDIUM", "quill@1.3.7")], "react-quill")] : []),
  ]
  const result: AnalysisResult = {
    target,
    before: alone ? [0, 0, 0, 0, 0] : [0, 1, 1, 0, 0],
    after: alone ? [0, xlsx ? 2 : 0, hiddenCve ? 1 : 0, 0, 0] : [0, xlsx ? 3 : 1, hiddenCve ? 2 : 1, 0, 0],
    warnings: [],
    dependencies: [...(xlsx ? [dependency("xlsx", "0.18.5", XLSX)] : []), dependency("date-fns", "4.1.0"), ...(peer ? [dependency("react-quill", "2.0.0")] : [])],
    advisories: { "CVE-2023-30533": { title: "Prototype pollution in xlsx", published: "2023-04-24T00:00:00Z" } },
    add: {
      unchanged: alone ? 0 : 150,
      packages,
      peers: peer ? [{ dependency: "react-quill", version: "2.0.0", peer: "react", range: "^16 || ^17 || ^18", projectVersion: "19.2.0" }] : [],
    },
  }
  const analysis = {
    id: "20261130T104200Z",
    projectId: "web-portal",
    state: "done",
    createdAt: "2026-11-30T10:42:00Z",
    trivyDbDate: "2026-11-30T06:00:00Z",
    add: { alone, packages: [] },
    result,
  } as unknown as Analysis
  return { analysis, result }
}
const project = { id: "web-portal", name: "web-portal", ecosystem: "npm", createdAt: "2026-11-01T10:00:00Z", analyses: [], exports: [] } as unknown as Project
const pipProject = { ...project, ecosystem: "pip" } as Project

type Server = (req: ExportRequest, result: AnalysisResult) => Partial<ReviewCheck>

const XLSX_NEED: ReasonNeed = { kind: "cve-without-fix", dependencies: ["xlsx"], version: "0.18.5", cves: ["CVE-2023-30533", "CVE-2024-22363"], covered: false }
const PEER_NEED: ReasonNeed = { kind: "peer-mismatch", dependencies: ["react-quill"], version: "2.0.0", peer: "react", peerVersion: "19.2.0", covered: false }
const has = (req: ExportRequest, name: string) => name in (req.selection ?? {})
const given = (req: ExportRequest, kind: string, name: string) => (req.reasons ?? []).some((r) => r.kind === kind && r.dependencies.join() === name)

/** The export's answer: each need is covered once a reason names it, and ready once nothing waits. */
function answerOf(req: ExportRequest, result: AnalysisResult, server: Server): ReviewCheck {
  const part = server(req, result)
  const needs = (part.needs ?? []).map((n) => ({ ...n, covered: given(req, n.kind, n.dependencies.join()) }))
  const refusals = part.refusals ?? []
  const added = (result.add?.packages ?? []).filter((p) => req.selection === undefined || Object.keys(req.selection).length === 0 || has(req, p.via ?? p.name)).map((p) => ({ name: p.name, version: p.version, ...(p.via ? { via: p.via } : {}) }))
  return {
    needs,
    refusals,
    reasonProblems: part.reasonProblems ?? [],
    signed: part.signed ?? { added, moves: [], peers: (result.add?.peers ?? []).filter((p) => has(req, p.dependency)) },
    ready: part.ready ?? (refusals.length === 0 && needs.every((n) => n.covered) && (part.reasonProblems ?? []).length === 0),
  }
}

/** The usual server: xlsx asks a reason for its CVEs, react-quill one for its peers, while each is in the request. */
const usual: Server = (req) => ({ needs: [...(has(req, "xlsx") ? [XLSX_NEED] : []), ...(has(req, "react-quill") ? [PEER_NEED] : [])] })

function show(review = reviewOf(), server: Server = usual, p: Project = project) {
  vi.mocked(getInstance).mockResolvedValue({ policy: { review: {} } } as never)
  vi.mocked(checkReview).mockImplementation(async (_p, _a, req) => answerOf(req, review.result, server))
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const view = render(
    <QueryClientProvider client={client}>
      <AddReview project={p} analysis={review.analysis} result={review.result} />
    </QueryClientProvider>,
  )
  return { ...view, client }
}
const before = (a: Element, b: Element) => expect(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
const seal = () => screen.getByRole("button", { name: /^Seal/ })
const lastCheck = () => vi.mocked(checkReview).mock.calls.at(-1)![2]
const queued = { id: "e1", projectId: "web-portal", analysisId: "20261130T104200Z", state: "queued", createdAt: "2026-11-30T10:50:00Z" } as never

async function decide(name: string, reason: string) {
  fireEvent.click(await screen.findByRole("button", { name: `Decide ${name}` }))
  const panel = await screen.findByRole("dialog")
  fireEvent.change(within(panel).getByRole("textbox"), { target: { value: reason } })
  fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
}

async function sealWhenReady() {
  await screen.findByRole("heading", { level: 1, name: "Ready to seal" })
  await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
  fireEvent.click(seal())
  await waitFor(() => expect(queueExport).toHaveBeenCalled())
  return vi.mocked(queueExport).mock.calls[0][2]
}

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  vi.mocked(queueExport).mockReset()
  vi.mocked(checkReview).mockReset()
  vi.mocked(getAnalysisLog).mockReset().mockResolvedValue("")
  vi.mocked(useJobEvents).mockReset().mockReturnValue(initialAnalysisEventsState)
})
afterEach(cleanup)

describe("AddReview", () => {
  it("shows what needs the developer first, then the CVEs before and after, then the groups", async () => {
    show()
    expect(await screen.findByRole("heading", { level: 1, name: "One thing needs you" })).toBeInTheDocument()
    expect(screen.getByText((_, el) => el?.tagName === "P" && el.textContent === "Analysed 30 Nov at 10:42 against the CVE database of 30 Nov")).toBeInTheDocument()
    const needs = document.querySelector("[data-add-needs]")!
    const known = document.querySelector("[data-known-cves]")!
    const added = screen.getByRole("button", { name: /2 packages added/ })
    before(needs, known)
    before(known, added)
    expect(within(known as HTMLElement).getByText("2")).toBeInTheDocument()
    expect(within(known as HTMLElement).getByText("4")).toBeInTheDocument()
    expect(added).toHaveAttribute("aria-expanded", "true")
    before(added, screen.getByRole("button", { name: /8 hidden dependencies/ }))
    expect(screen.getByText(/150 packages/)).toBeInTheDocument()
    expect(within(needs as HTMLElement).getByText("Reason missing")).toBeInTheDocument()
    expect(within(needs as HTMLElement).getByText("2 known CVEs")).toBeInTheDocument()
  })

  it("puts hidden dependencies under the package the check names, the groups with a CVE first", async () => {
    show(reviewOf({ peer: true, hiddenCve: true, hidden: 6 }))
    fireEvent.click(await screen.findByRole("button", { name: /7 hidden dependencies/ }))
    const hidden = document.querySelector("[data-add-group=hidden]") as HTMLElement
    const vias = within(hidden).getAllByText(/^via /).map((el) => el.closest("td")!.textContent)
    expect(vias).toEqual(["via react-quill · 4 packages", "via date-fns · 3 packages"])
  })

  it("moves a hidden package shared by two named ones under the other once one is removed", async () => {
    const review = reviewOf({ xlsx: false, hidden: 0 })
    review.result.add!.packages.push({ ...review.result.add!.packages[0], name: "left-pad", via: undefined }, { ...review.result.add!.packages[0], name: "shared", version: "1.0.0", cves: [{ id: "CVE-2026-1", severity: "HIGH", package: "shared@1.0.0", fixedIn: "" }] })
    review.result.dependencies.push({ ...review.result.dependencies[0], name: "left-pad" })
    const server: Server = (req) => {
      const via = has(req, "date-fns") ? "date-fns" : "left-pad"
      const named = ["date-fns", "left-pad"].filter((n) => has(req, n))
      return {
        needs: [{ kind: "cve-without-fix", dependencies: [via], version: "1.0.0", cves: ["CVE-2026-1"], covered: false }],
        signed: { added: [...named.map((n) => ({ name: n, version: "4.1.0" })), { name: "shared", version: "1.0.0", via }], moves: [], peers: [] },
      }
    }
    show(review, server)
    fireEvent.click(await screen.findByRole("button", { name: /1 hidden dependency/ }))
    expect(within(document.querySelector("[data-add-group=hidden]") as HTMLElement).getByText(/^via /).closest("td")).toHaveTextContent("via date-fns · 1 package")
    fireEvent.click(screen.getByRole("button", { name: "Decide shared" }))
    const panel = await screen.findByRole("dialog")
    fireEvent.click(within(panel).getByRole("radio", { name: "Leave out" }))
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(within(document.querySelector("[data-add-group=hidden]") as HTMLElement).getByText(/^via /).closest("td")).toHaveTextContent("via left-pad · 1 package"))
    expect(lastCheck().selection).toEqual({ "left-pad": ["4.1.0"] })
    expect(screen.getByRole("button", { name: /1 package added/ })).toBeInTheDocument()
  })

  it("shows 15 then Show all with the header kept in view", async () => {
    show(reviewOf({ hidden: 40 }))
    fireEvent.click(await screen.findByRole("button", { name: /40 hidden dependencies/ }))
    const hidden = document.querySelector("[data-add-group=hidden]")!
    expect(within(hidden as HTMLElement).getAllByText(/^dep-/)).toHaveLength(15)
    expect(within(hidden as HTMLElement).getByText("15 of 40")).toBeInTheDocument()
    for (const th of within(hidden as HTMLElement).getAllByRole("columnheader")) expect(th.className).toContain("sticky")
    const all = within(hidden as HTMLElement).getByRole("button", { name: "Show all 40 hidden dependencies" })
    expect(all).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(all)
    expect(within(hidden as HTMLElement).getAllByText(/^dep-/)).toHaveLength(40)
  })

  it("shows no before and no unchanged group for Add only", async () => {
    show(reviewOf({ alone: true }))
    const known = (await screen.findByText("Known CVEs")).closest("[data-known-cves]") as HTMLElement
    expect(within(known).queryByText("to")).not.toBeInTheDocument()
    expect(known.querySelector("[data-after-total]")).toHaveTextContent(/^2$/)
    expect(known.querySelector("[data-before-total]")).toBeNull()
    expect(screen.queryByText(/packages unchanged/)).not.toBeInTheDocument()
  })

  it("states an unresolved peer conflict first with Remove and Decide, Carry or Leave out", async () => {
    show(reviewOf({ peer: true, xlsx: false }))
    const needs = (await screen.findByText(/No react-quill release accepts react 19\.2\.0/)).closest("[data-add-needs]") as HTMLElement
    expect(within(needs).getByText("^16 || ^17 || ^18")).toBeInTheDocument()
    expect(within(needs).getByRole("button", { name: "Remove react-quill" })).toBeInTheDocument()
    fireEvent.click(within(needs).getByRole("button", { name: "Decide react-quill" }))
    const panel = await screen.findByRole("dialog")
    expect(within(panel).getByRole("radio", { name: "Carry" })).toBeInTheDocument()
    fireEvent.click(within(panel).getByRole("radio", { name: "Leave out" }))
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(screen.queryByText(/No react-quill release accepts/)).not.toBeInTheDocument())
    expect(await screen.findByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /1 package added/ })).toBeInTheDocument()
  })

  it("shows the CVEs, their dates, the newest version and the publisher in Decide, and no author", async () => {
    show()
    fireEvent.click(await screen.findByRole("button", { name: "Decide xlsx" }))
    const panel = await screen.findByRole("dialog")
    expect(within(panel).getByText("CVE-2024-22363")).toBeInTheDocument()
    expect(within(panel).getByText("Prototype pollution in xlsx")).toBeInTheDocument()
    expect(within(panel).getByText("24 Apr 2023")).toBeInTheDocument()
    expect(within(panel).getByText("Newest version")).toBeInTheDocument()
    expect(within(panel).getByText("Publisher")).toBeInTheDocument()
    expect(within(panel).getByText("sheetjs")).toBeInTheDocument()
    expect(within(panel).queryByText(/author/i)).not.toBeInTheDocument()
  })

  it("asks a major jump's reason and sends it as the check names it", async () => {
    vi.mocked(queueExport).mockResolvedValue(queued)
    const server: Server = () => ({ needs: [{ kind: "major-jump", dependencies: ["date-fns"], version: "4.1.0", from: "2.30.0", covered: false }] })
    show(reviewOf({ xlsx: false }), server)
    expect(await screen.findByText(/date-fns 2\.30\.0 to 4\.1\.0 leaves its major line/)).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    await decide("date-fns", "We moved to the v4 API last sprint")
    const sent = await sealWhenReady()
    expect(sent.reasons).toEqual([{ kind: "major-jump", dependencies: ["date-fns"], text: "We moved to the v4 API last sprint" }])
  })

  it("asks the major jump of the peer version taken and sends the move with its reason", async () => {
    vi.mocked(queueExport).mockResolvedValue(queued)
    const review = reviewOf({ xlsx: false, peer: true })
    review.result.dependencies.push({ ...dependency("react", "19.2.0"), current: "18.3.1" })
    const server: Server = (req) => ({ needs: has(req, "react") ? [{ kind: "major-jump", dependencies: ["react"], version: "19.2.0", from: "18.3.1", covered: false }] : [] })
    show(review, server)
    expect(await screen.findByText(/react 18\.3\.1 to 19\.2\.0 leaves its major line/)).toBeInTheDocument()
    expect(lastCheck().selection).toMatchObject({ react: ["19.2.0"], "react-quill": ["2.0.0"] })
    await decide("react", "The editor needs react 19")
    const sent = await sealWhenReady()
    expect(sent.selection).toMatchObject({ react: ["19.2.0"] })
    expect(sent.reasons).toEqual([{ kind: "major-jump", dependencies: ["react"], text: "The editor needs react 19" }])
  })

  it("asks a yanked pip release's reason and sends it", async () => {
    vi.mocked(queueExport).mockResolvedValue(queued)
    const server: Server = () => ({ needs: [{ kind: "yanked", dependencies: ["xlsx"], version: "0.18.5", covered: false }] })
    show(reviewOf({ xlsx: true }), server, pipProject)
    expect(await screen.findByText(/xlsx 0\.18\.5 is yanked/)).toBeInTheDocument()
    await decide("xlsx", "The fixed release breaks our parser")
    const sent = await sealWhenReady()
    expect(sent.reasons).toEqual([{ kind: "yanked", dependencies: ["xlsx"], text: "The fixed release breaks our parser" }])
  })

  it("seals a package with two peer conflicts with one reason and shows a refused Seal's cause", async () => {
    const scrolled = vi.fn()
    Element.prototype.scrollIntoView = scrolled
    const review = reviewOf({ xlsx: false, peer: true })
    review.result.add!.peers.push({ dependency: "react-quill", version: "2.0.0", peer: "react-dom", range: "^16 || ^17 || ^18", projectVersion: "19.2.0", accepting: "1.3.5" })
    vi.mocked(queueExport).mockRejectedValue(new ProblemError(400, { title: "invalid export reasons", status: 400, detail: "review.peerMismatch is refuse: no react-quill release accepts react 19.2.0" } as never))
    show(review, () => ({ needs: [PEER_NEED, { ...PEER_NEED, peer: "react-dom" }] }))
    await screen.findByText(/No react-quill release accepts react 19\.2\.0\./)
    expect(screen.getByText(/react-quill 1\.3\.5 accepts react-dom 19\.2\.0\./)).toBeInTheDocument()
    expect(screen.getAllByRole("button", { name: "Decide react-quill" })).toHaveLength(1)
    await decide("react-quill", "Our editor pins react 19 and quill works with it")
    const sent = await sealWhenReady()
    expect(sent).toEqual({ selection: { "date-fns": ["4.1.0"], "react-quill": ["2.0.0"] }, includeProject: false, reasons: [{ kind: "peer-mismatch", dependencies: ["react-quill"], text: "Our editor pins react 19 and quill works with it" }] })
    const notice = (await screen.findByText("review.peerMismatch is refuse: no react-quill release accepts react 19.2.0")).closest("[data-seal-cause]")
    await waitFor(() => expect(notice).toHaveFocus())
    expect(scrolled).toHaveBeenCalledWith({ block: "nearest" })
  })

  it("shows each refusal the check gives in Refused with Remove, and opens Seal once it is gone", async () => {
    const server: Server = (req) => ({ refusals: has(req, "xlsx") ? ["review.cveWithoutFix is refuse: xlsx 0.18.5 keeps CVE-2023-30533 and CVE-2024-22363, which no version fixes, and cannot cross"] : [] })
    show(reviewOf(), server)
    const band = (await screen.findByText("Refused")).closest("[data-add-refused]") as HTMLElement
    expect(within(band).getByText("xlsx 0.18.5 keeps CVE-2023-30533 and CVE-2024-22363, which no version fixes, and cannot cross.")).toBeInTheDocument()
    expect(within(band).getAllByRole("button").map((b) => b.textContent)).toEqual(["Remove xlsx"])
    expect(screen.queryByRole("button", { name: "Decide xlsx" })).not.toBeInTheDocument()
    expect(screen.getByText("Opens once xlsx is out of the add.")).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    fireEvent.click(within(band).getByRole("button", { name: "Remove xlsx" }))
    await waitFor(() => expect(screen.queryByText("Refused")).not.toBeInTheDocument())
    expect(screen.getByRole("button", { name: /1 package added/ })).toBeInTheDocument()
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
  })

  it("offers one Remove for a package that two refusals name", async () => {
    const server: Server = () => ({
      refusals: [
        "review.cveWithoutFix is refuse: xlsx 0.18.5 keeps CVE-2023-30533, which no version fixes, and cannot cross",
        "review.cveWithoutFix is refuse: xlsx 0.18.5 keeps CVE-2024-22363, which no version fixes, and cannot cross",
      ],
    })
    show(reviewOf(), server)
    const band = (await screen.findByText("Refused")).closest("[data-add-refused]") as HTMLElement
    expect(within(band).getAllByRole("button").map((b) => b.textContent)).toEqual(["Remove xlsx"])
  })

  it("opens again without the packages a cancelled export left out, and seals what it asked for", async () => {
    const cancelled = { id: "e0", projectId: "web-portal", analysisId: "20261130T104200Z", state: "cancelled", createdAt: "2026-11-30T10:45:00Z", selection: { "date-fns": ["4.1.0"] } }
    vi.mocked(queueExport).mockResolvedValue(queued)
    show(reviewOf(), usual, { ...project, exports: [cancelled] } as unknown as Project)
    const sent = await sealWhenReady()
    expect(sent.selection).toEqual({ "date-fns": ["4.1.0"] })
    expect(screen.getByRole("button", { name: /1 package added/ })).toBeInTheDocument()
  })

  it("leaves out what a cancelled export left out when its record arrives after Review opened on it queued", async () => {
    const cancelled = { id: "e0", projectId: "web-portal", analysisId: "20261130T104200Z", state: "cancelled", createdAt: "2026-11-30T10:45:00Z", selection: { "date-fns": ["4.1.0"] } }
    vi.mocked(queueExport).mockResolvedValue(queued)
    const review = reviewOf()
    const { client, rerender } = show(review, usual, { ...project, exports: [{ ...cancelled, state: "queued", selection: undefined }] } as unknown as Project)
    await screen.findByRole("button", { name: /2 packages added/ })
    rerender(
      <QueryClientProvider client={client}>
        <AddReview project={{ ...project, exports: [cancelled] } as unknown as Project} analysis={review.analysis} result={review.result} />
      </QueryClientProvider>,
    )
    const sent = await sealWhenReady()
    expect(sent.selection).toEqual({ "date-fns": ["4.1.0"] })
  })

  it("keeps a package left out while an export was queued out when its cancelled record arrives", async () => {
    // Review stays open in another tab while the seal of both packages waits; that tab leaves xlsx out, then the seal is cancelled.
    const cancelled = { id: "e0", projectId: "web-portal", analysisId: "20261130T104200Z", state: "cancelled", createdAt: "2026-11-30T10:45:00Z", selection: { xlsx: ["0.18.5"], "date-fns": ["4.1.0"] } }
    vi.mocked(queueExport).mockResolvedValue(queued)
    const review = reviewOf()
    const { client, rerender } = show(review, usual, { ...project, exports: [{ ...cancelled, state: "queued", selection: undefined }] } as unknown as Project)
    fireEvent.click(await screen.findByRole("button", { name: "Decide xlsx" }))
    const panel = await screen.findByRole("dialog")
    fireEvent.click(within(panel).getByRole("radio", { name: "Leave out" }))
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    await screen.findByRole("button", { name: /1 package added/ })
    rerender(
      <QueryClientProvider client={client}>
        <AddReview project={{ ...project, exports: [cancelled] } as unknown as Project} analysis={review.analysis} result={review.result} />
      </QueryClientProvider>,
    )
    const sent = await sealWhenReady()
    expect(sent.selection).toEqual({ "date-fns": ["4.1.0"] })
  })

  it("keeps what a later stopped export asked for when an earlier one reads as the latest again", async () => {
    // The later seal is removed or skipped as unreadable, so the earlier record is the latest the project lists.
    const earlier = { id: "e0", projectId: "web-portal", analysisId: "20261130T104200Z", state: "cancelled", createdAt: "2026-11-30T10:45:00Z", selection: { "date-fns": ["4.1.0"] } }
    const later = { ...earlier, id: "e1", state: "failed", createdAt: "2026-11-30T10:50:00Z", selection: { xlsx: ["0.18.5"], "date-fns": ["4.1.0"] } }
    vi.mocked(queueExport).mockResolvedValue(queued)
    const review = reviewOf()
    const { client, rerender } = show(review, usual, { ...project, exports: [earlier] } as unknown as Project)
    const read = (exports: object[]) =>
      rerender(
        <QueryClientProvider client={client}>
          <AddReview project={{ ...project, exports } as unknown as Project} analysis={review.analysis} result={review.result} />
        </QueryClientProvider>,
      )
    await screen.findByRole("button", { name: /1 package added/ })
    read([earlier, later])
    await screen.findByRole("button", { name: /2 packages added/ })
    read([earlier])
    await decide("xlsx", "Reads the sheets our own staff upload")
    const sent = await sealWhenReady()
    expect(sent.selection).toEqual({ xlsx: ["0.18.5"], "date-fns": ["4.1.0"] })
  })

  it("keeps Seal disabled with what opens it", async () => {
    show()
    await screen.findByText("Opens once xlsx has a reason.")
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Opens once xlsx has a reason.")
    fireEvent.click(seal())
    expect(queueExport).not.toHaveBeenCalled()
  })

  it("keeps Seal shut while the check fails, with a short reason", async () => {
    show(reviewOf({ xlsx: false }), () => {
      throw new ProblemError(500, { title: "Internal Server Error", status: 500 } as never)
    })
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      expect(await screen.findByText("Opens once the check answers.")).toBeInTheDocument()
      expect(seal()).toHaveAttribute("aria-disabled", "true")
      fireEvent.click(seal())
      expect(queueExport).not.toHaveBeenCalled()
      // Only the tools' wait asks again: another failure stays as it is.
      const asked = vi.mocked(checkReview).mock.calls.length
      await vi.advanceTimersByTimeAsync(10_000)
      expect(checkReview).toHaveBeenCalledTimes(asked)
    } finally {
      vi.useRealTimers()
    }
  })

  it("shows a short loading line before the first answer, never 0 packages added", async () => {
    // An answer that never comes: the one-shot mock wins over the usual one.
    vi.mocked(checkReview).mockImplementationOnce(() => new Promise(() => {}))
    show(reviewOf({ xlsx: false }))
    expect(await screen.findByText("Loading the packages added.")).toBeInTheDocument()
    expect(screen.queryByText(/0 packages/)).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /packages added/ })).not.toBeInTheDocument()
  })

  it("shows a reason the check finds wrong where the reasons are", async () => {
    show(reviewOf({ xlsx: false }), () => ({ reasonProblems: ["the reason for left-pad covers nothing"] }))
    expect(await screen.findByText("the reason for left-pad covers nothing")).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })

  it("titles Ready to seal and sends only the reasons for the needs the check listed", async () => {
    vi.mocked(queueExport).mockResolvedValue(queued)
    localStorage.setItem("sealift:reasons:20261130T104200Z", JSON.stringify({ "cve-without-fix:left-pad": "an old reason" }))
    show(reviewOf({ xlsx: false, peer: true }))
    await decide("react-quill", "Our editor pins react 19 and quill works with it")
    const sent = await sealWhenReady()
    expect(sent.reasons).toEqual([{ kind: "peer-mismatch", dependencies: ["react-quill"], text: "Our editor pins react 19 and quill works with it" }])
  })

  it("offers Back to Check on a failed add and keeps the rows", async () => {
    const failed = { ...reviewOf().analysis, state: "failed", result: undefined, failure: { step: "resolve-project", message: "resolve project: pnpm install: ERR_PNPM_NO_MATCHING_VERSION No matching version found for xlsx@0.18.5: exit status 1" } } as Analysis
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={client}>
        <AnalysisScreen projectId="web-portal" project={{ ...project, analyses: [failed] } as Project} analysis={failed} onChanged={vi.fn()} onNavigateStep={vi.fn()} />
      </QueryClientProvider>,
    )
    const back = await screen.findByRole("link", { name: "Back to Check" })
    expect(back).toHaveAttribute("href", "/add?from=20261130T104200Z&project=web-portal")
    expect(screen.queryByText("Replace package.json")).not.toBeInTheDocument()
  })

  it("shows no Signals figure", async () => {
    show()
    await screen.findByText("Known CVEs")
    expect(screen.queryByText(/Signals/)).not.toBeInTheDocument()
  })

  it("sends a refused pip package back to Check", async () => {
    show(reviewOf(), () => ({ refusals: ["review.cveWithoutFix is refuse: xlsx 0.18.5 keeps CVE-2023-30533, which no version fixes, and cannot cross"] }), pipProject)
    const band = (await screen.findByText("Refused")).closest("[data-add-refused]") as HTMLElement
    expect(within(band).getByRole("link", { name: "Back to Check" })).toHaveAttribute("href", "/add?from=20261130T104200Z&project=web-portal")
    expect(within(band).queryByRole("button", { name: /Remove/ })).not.toBeInTheDocument()
    expect(screen.getByText("Take xlsx out at Check.")).toBeInTheDocument()
  })
})

describe("AddReview while the instance prepares its tools", () => {
  const WAIT = "This instance is still preparing its tools"
  // The body the export's own check writes while the start still prepares Trivy.
  const preparing = () => new ProblemError(409, { type: "tools-missing", title: "tools not ready", status: 409, detail: "the start has not prepared every tool yet; missing lists what it waits for", missing: ["trivy"] })
  const ready = reviewOf({ xlsx: false })

  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  // The first answers given are tools-missing, the ones after them the usual check's.
  function showPreparing(answers: number) {
    let calls = 0
    return show(ready, (req, result) => {
      calls += 1
      if (calls <= answers) throw preparing()
      return usual(req, result)
    })
  }

  it("titles the page with the tools still being prepared and keeps Seal disabled", async () => {
    showPreparing(Infinity)
    expect(await screen.findByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Opens once its tools are ready.")
  })

  it("never reads Ready to seal on a tools-missing answer", async () => {
    const { client } = show(ready)
    await screen.findByRole("heading", { level: 1, name: "Ready to seal" })
    vi.mocked(checkReview).mockRejectedValue(preparing())
    await client.invalidateQueries({ queryKey: ["review-check"] })
    expect(await screen.findByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(screen.queryByText("Ready to seal")).not.toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })

  it("asks the check again every 5 seconds while the tools are prepared", async () => {
    showPreparing(Infinity)
    await screen.findByRole("heading", { level: 1, name: WAIT })
    const asked = vi.mocked(checkReview).mock.calls.length
    await vi.advanceTimersByTimeAsync(4_000)
    expect(checkReview).toHaveBeenCalledTimes(asked)
    await vi.advanceTimersByTimeAsync(1_000)
    expect(checkReview).toHaveBeenCalledTimes(asked + 1)
    await vi.advanceTimersByTimeAsync(5_000)
    expect(checkReview).toHaveBeenCalledTimes(asked + 2)
    expect(screen.getByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
  })

  it("keeps its title and its one alert while it asks again", async () => {
    showPreparing(Infinity)
    await screen.findByRole("heading", { level: 1, name: WAIT })
    const alert = screen.getByRole("alert")
    // A slow re-ask: the query holds neither an answer nor an error while it runs.
    vi.mocked(checkReview).mockImplementation(() => new Promise((_, reject) => setTimeout(() => reject(preparing()), 200)))
    const asked = vi.mocked(checkReview).mock.calls.length
    await vi.advanceTimersByTimeAsync(5_000)
    expect(checkReview).toHaveBeenCalledTimes(asked + 1)
    expect(screen.getByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(screen.getAllByRole("alert")).toEqual([alert])
    expect(seal()).toHaveAccessibleDescription("Opens once its tools are ready.")
    await vi.advanceTimersByTimeAsync(200)
    expect(screen.getByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(screen.getAllByRole("alert")).toEqual([alert])
  })

  it("keeps the last answer's needs and lists while a new request waits for the tools", async () => {
    show()
    await screen.findByRole("heading", { level: 1, name: "One thing needs you" })
    // From the recorded reason on, every check meets the tools being prepared and answers after 200 ms.
    vi.mocked(checkReview).mockImplementation(() => new Promise((_, reject) => setTimeout(() => reject(preparing()), 200)))
    await decide("xlsx", "No release fixes either CVE and the parser reads trusted files only")
    await screen.findByRole("heading", { level: 1, name: WAIT })
    const kept = () => {
      expect(screen.getByRole("button", { name: /2 packages added/ })).toBeInTheDocument()
      const needs = document.querySelector("[data-add-needs]") as HTMLElement
      expect(within(needs).getByText("2 known CVEs")).toBeInTheDocument()
      expect(within(needs).getByRole("button", { name: "Decide xlsx" })).toBeInTheDocument()
    }
    kept()
    const asked = vi.mocked(checkReview).mock.calls.length
    await vi.advanceTimersByTimeAsync(5_000)
    expect(checkReview).toHaveBeenCalledTimes(asked + 1)
    kept()
    await vi.advanceTimersByTimeAsync(200)
    kept()
    expect(screen.getByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })

  it("drops the wait when the check fails for another cause", async () => {
    showPreparing(Infinity)
    await screen.findByRole("heading", { level: 1, name: WAIT })
    vi.mocked(checkReview).mockRejectedValue(new ProblemError(500, { type: "about:blank", title: "check review", status: 500, detail: "read analysis: permission denied" }))
    await vi.advanceTimersByTimeAsync(5_000)
    await waitFor(() => expect(seal()).toHaveAccessibleDescription("Opens once the check answers."))
    expect(screen.queryByRole("heading", { level: 1, name: WAIT })).not.toBeInTheDocument()
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("opens on the next answer once the tools are ready", async () => {
    showPreparing(1)
    await screen.findByRole("heading", { level: 1, name: WAIT })
    await vi.advanceTimersByTimeAsync(5_000)
    expect(await screen.findByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    expect(screen.queryByText("Follow their preparation on Home")).not.toBeInTheDocument()
    const asked = vi.mocked(checkReview).mock.calls.length
    await vi.advanceTimersByTimeAsync(10_000)
    expect(checkReview).toHaveBeenCalledTimes(asked)
  })

  it("enters the wait when Seal meets the tools being prepared", async () => {
    Element.prototype.scrollIntoView = vi.fn()
    show(ready)
    vi.mocked(queueExport).mockRejectedValue(preparing())
    await screen.findByRole("heading", { level: 1, name: "Ready to seal" })
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    // The tools went missing after the check answered: only Seal learns it.
    vi.mocked(checkReview).mockRejectedValue(preparing())
    fireEvent.click(seal())
    expect(await screen.findByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })

  it("offers Follow their preparation on Home", async () => {
    showPreparing(Infinity)
    expect(await screen.findByRole("link", { name: "Follow their preparation on Home" })).toHaveAttribute("href", "/")
  })
})

describe("AddReview's tools notice", () => {
  const preparing = () => new ProblemError(409, { type: "tools-missing", title: "tools not ready", status: 409, detail: "the start has not prepared every tool yet; missing lists what it waits for", missing: ["trivy", "trivy-db"] })

  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it("names what it waits for, never the API's title and detail", async () => {
    show(reviewOf({ xlsx: false }), () => {
      throw preparing()
    })
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("Waiting for Trivy and the CVE database.")
    expect(alert).not.toHaveTextContent(/tools not ready|missing lists/)
  })

  it("moves the focus to the title when the wait ends under it", async () => {
    let calls = 0
    show(reviewOf({ xlsx: false }), (req, result) => {
      calls += 1
      if (calls === 1) throw preparing()
      return usual(req, result)
    })
    const link = await screen.findByRole("link", { name: "Follow their preparation on Home" })
    link.focus()
    await vi.advanceTimersByTimeAsync(5_000)
    const title = await screen.findByRole("heading", { level: 1, name: "Ready to seal" })
    await waitFor(() => expect(title).toHaveFocus())
  })
})

describe("signals on an add", () => {
  it("shows the Signals band for an add's packages", async () => {
    vi.mocked(queueExport).mockResolvedValue(queued)
    const review = reviewOf()
    const signal = { kind: "new-package" as const, seen: "2026-12-02", source: { kind: "registry", host: "registry.npmjs.org" }, facts: { versions: 1, created: "2026-11-28" } }
    review.result.signals = [{ name: "date-fns", version: "4.1.0", direct: true, published: "2026-11-28T09:00:00Z", signals: [signal] }]
    const server: Server = (req) => ({ needs: has(req, "date-fns") ? [{ kind: "signal", dependencies: ["date-fns@4.1.0"], version: "4.1.0", covered: false }] : [] })
    show(review, server)
    const band = await screen.findByRole("group", { name: /^1 signal in 1 of \d+ packages/ })
    expect(within(band).getByText("New package")).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Releases that need a reason" })).not.toBeInTheDocument()
    await decide("date-fns", "Our own team published it")
    const sent = await sealWhenReady()
    expect(sent.reasons).toContainEqual({ kind: "signal", dependencies: ["date-fns@4.1.0"], text: "Our own team published it" })
  })
})
