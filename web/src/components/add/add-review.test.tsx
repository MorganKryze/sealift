import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { ProblemError } from "@/api/client"
import { getAnalysisLog, queueExport, type Analysis, type AnalysisResult, type Project } from "@/api/projects"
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
  getAnalysisLog: vi.fn(),
}))

type Rule = "reason" | "refuse"
const policy = (cveWithoutFix: Rule = "reason", peerMismatch: Rule = "reason") => ({ proposeOtherMajors: false, majorJump: "reason", cveWithoutFix, yanked: "reason", peerMismatch })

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

function show(review = reviewOf(), rules = policy()) {
  vi.mocked(getInstance).mockResolvedValue({ policy: { review: rules } } as never)
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <AddReview project={project} analysis={review.analysis} result={review.result} />
    </QueryClientProvider>,
  )
}
const before = (a: Element, b: Element) => expect(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
const seal = () => screen.getByRole("button", { name: /^Seal/ })

beforeEach(() => {
  localStorage.clear()
  vi.mocked(queueExport).mockReset()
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

  it("puts hidden dependencies under their package with the groups with a CVE first", async () => {
    show(reviewOf({ peer: true, hiddenCve: true, hidden: 6 }))
    fireEvent.click(await screen.findByRole("button", { name: /7 hidden dependencies/ }))
    const hidden = document.querySelector("[data-add-group=hidden]") as HTMLElement
    const vias = within(hidden).getAllByText(/^via /).map((el) => el.closest("td")!.textContent)
    expect(vias).toEqual(["via react-quill · 4 packages", "via date-fns · 3 packages"])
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
    expect(screen.getByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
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

  it("shows Refused with the fact and Remove only", async () => {
    show(reviewOf(), policy("refuse"))
    const band = (await screen.findByText("Refused")).closest("[data-add-refused]") as HTMLElement
    expect(within(band).getByText("No xlsx release on npm fixes these two.")).toBeInTheDocument()
    expect(within(band).getAllByRole("button").map((b) => b.textContent)).toEqual(["Remove xlsx"])
    expect(screen.queryByRole("button", { name: "Decide xlsx" })).not.toBeInTheDocument()
    expect(screen.getByText("Opens once xlsx is out of the add.")).toBeInTheDocument()
    fireEvent.click(within(band).getByRole("button", { name: "Remove xlsx" }))
    expect(screen.queryByText("Refused")).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: /1 package added/ })).toBeInTheDocument()
  })

  it("keeps Seal disabled with what opens it", async () => {
    show()
    await screen.findByText("Opens once xlsx has a reason.")
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Opens once xlsx has a reason.")
    fireEvent.click(seal())
    expect(queueExport).not.toHaveBeenCalled()
  })

  it("titles Ready to seal when nothing waits", async () => {
    vi.mocked(queueExport).mockResolvedValue({ id: "e1", projectId: "web-portal", analysisId: "20261130T104200Z", state: "queued", createdAt: "2026-11-30T10:50:00Z" })
    show(reviewOf({ xlsx: false, peer: true }), policy())
    await screen.findByText(/No react-quill release accepts/)
    fireEvent.click(screen.getByRole("button", { name: "Decide react-quill" }))
    const panel = await screen.findByRole("dialog")
    fireEvent.change(within(panel).getByRole("textbox"), { target: { value: "Our editor pins react 19 and quill works with it" } })
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    expect(await screen.findByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
    expect(seal()).not.toHaveAttribute("aria-disabled")
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0]).toEqual([
      "web-portal",
      "20261130T104200Z",
      {
        selection: { "date-fns": ["4.1.0"], "react-quill": ["2.0.0"] },
        includeProject: false,
        reasons: [{ kind: "peer-mismatch", dependencies: ["react-quill"], text: "Our editor pins react 19 and quill works with it" }],
      },
    ])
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
  it("seals a package with two peer conflicts with one reason and shows a refused Seal's cause", async () => {
    const review = reviewOf({ xlsx: false, peer: true })
    review.result.add!.peers.push({ dependency: "react-quill", version: "2.0.0", peer: "react-dom", range: "^16 || ^17 || ^18", projectVersion: "19.2.0", accepting: "1.3.5" })
    vi.mocked(queueExport).mockRejectedValue(new ProblemError(400, { title: "invalid export reasons", status: 400, detail: "review.peerMismatch is refuse: no react-quill release accepts react 19.2.0" } as never))
    show(review, policy())
    await screen.findByText(/No react-quill release accepts react 19\.2\.0\./)
    expect(screen.getByText(/react-quill 1\.3\.5 accepts react-dom 19\.2\.0\./)).toBeInTheDocument()
    expect(screen.getAllByRole("button", { name: "Decide react-quill" })).toHaveLength(1)
    fireEvent.click(screen.getByRole("button", { name: "Decide react-quill" }))
    const panel = await screen.findByRole("dialog")
    fireEvent.change(within(panel).getByRole("textbox"), { target: { value: "Our editor pins react 19 and quill works with it" } })
    fireEvent.click(within(panel).getByRole("button", { name: /Record/ }))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].reasons).toEqual([{ kind: "peer-mismatch", dependencies: ["react-quill"], text: "Our editor pins react 19 and quill works with it" }])
    expect(await screen.findByText("review.peerMismatch is refuse: no react-quill release accepts react 19.2.0")).toBeInTheDocument()
  })

  it("sends a refused pip package back to Check", async () => {
    vi.mocked(getInstance).mockResolvedValue({ policy: { review: policy("refuse") } } as never)
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={client}>
        <AddReview project={{ ...project, ecosystem: "pip" } as Project} analysis={reviewOf().analysis} result={reviewOf().result} />
      </QueryClientProvider>,
    )
    const band = (await screen.findByText("Refused")).closest("[data-add-refused]") as HTMLElement
    expect(within(band).getByRole("link", { name: "Back to Check" })).toHaveAttribute("href", "/add?from=20261130T104200Z&project=web-portal")
    expect(within(band).queryByRole("button", { name: /Remove/ })).not.toBeInTheDocument()
    expect(screen.getByText("Take xlsx out at Check.")).toBeInTheDocument()
  })
})
