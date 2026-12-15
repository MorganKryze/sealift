import { QueryClient, QueryClientProvider, onlineManager } from "@tanstack/react-query"
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ComponentType, ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { ProblemError } from "@/api/client"
import { checkReview, getProject, getSelection, queueAnalysis, queueExport, resolveSelection, setPipPython, type Analysis, type Export, type Project, type ReviewCheck } from "@/api/projects"
import { PipReviewScreen, sortVersions } from "@/components/session/pip-review-screen"
import type { PipAnalysisResult, PipPackage } from "@/lib/pipReview"
import { Route as RootRoute } from "@/routes/__root"
import { Route } from "@/routes/crossings.$projectId"

const router = vi.hoisted(() => ({ navigate: vi.fn(), search: {} as Record<string, string> }))

vi.mock("@tanstack/react-router", () => ({
  createRootRoute: (options: object) => ({ options }),
  redirect: (options: object) => options,
  createFileRoute: () => (options: object) => ({ options, useParams: () => ({ projectId: "ledger-service" }), useSearch: () => router.search }),
  useNavigate: () => router.navigate,
  Link: ({ children }: { children: ReactNode }) => <a href="/">{children}</a>,
}))
vi.mock("@/api/projects", async () => {
  const actual = await vi.importActual<typeof import("@/api/projects")>("@/api/projects")
  return { ...actual, queueExport: vi.fn(), getProject: vi.fn(), checkReview: vi.fn(), queueAnalysis: vi.fn(), resolveSelection: vi.fn(), getSelection: vi.fn(), setPipPython: vi.fn() }
})
vi.mock("@/components/session/export-screen", () => ({ ExportScreen: () => <p>export screen</p> }))

const target = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
const ID = "20261125T091500Z"
const wheel = (name: string, version: string, tag = "py3-none-any") => ({ file: `${name}-${version}-${tag}.whl`, url: `https://files.example/${name}`, sha256: "a".repeat(64), size: 1000 })
const finding = (id: string, severity: string, fixedVersions: string[] = []) => ({ id, severity, fixedVersions })
const at = (file: string, line: number) => [{ file, line }]

function pkg(name: string, version: string, more: Partial<PipPackage> = {}): PipPackage {
  return { name, version, files: ["requirements.txt"], wheel: wheel(name, version), cves: [], ...more }
}
const previous = { projectId: "ledger-service", projectName: "ledger-service", exportId: "20261120T102000Z", analysisId: "20261120T101500Z", sealedAt: "2026-11-20T10:20:00Z" }
const same = (version: string, cves: PipPackage["cves"] = []) => ({ version, cves, majorJump: false })

const PACKAGES = [
  pkg("attrs", "24.2.0", { pinnedAt: at("requirements.txt", 2) }),
  pkg("django", "5.1.4", { pinnedAt: at("requirements.txt", 3), previous: { version: "4.2.16", cves: [finding("CVE-2024-45230", "HIGH", ["4.2.17"])], majorJump: true } }),
  pkg("ecdsa", "0.19.1", { pinnedAt: at("requirements.txt", 5), cves: [finding("CVE-2024-23342", "HIGH")], previous: same("0.19.1", [finding("CVE-2024-23342", "HIGH")]) }),
  pkg("idna", "3.10", { files: [], previous: same("3.10") }),
  pkg("pillow", "10.4.0", { pinnedAt: at("requirements.txt", 7), wheel: wheel("pillow", "10.4.0", "cp311-cp311-manylinux_2_28_x86_64"), previous: same("10.2.0", [finding("CVE-2024-28219", "HIGH", ["10.3.0"])]) }),
  pkg("requests", "2.32.0", { pinnedAt: at("requirements.txt", 6), yanked: { reason: "Yanked due to conflicts with CVE-2024-35195 mitigation" }, previous: same("2.32.0") }),
]
const NO_WHEEL = pkg("psycopg2", "2.9.10", { pinnedAt: at("requirements.txt", 4), wheel: undefined, previous: same("2.9.9") })

function resultOf(packages: PipPackage[], more: Partial<PipAnalysisResult> = {}): PipAnalysisResult {
  return { target, files: ["requirements.txt", "constraints.txt"], packages, blocking: [], warnings: [], previous, ...more }
}
const analysisOf = (pipResult: PipAnalysisResult, id = ID) => ({ id, projectId: "ledger-service", state: "done", createdAt: "2026-11-25T09:15:00Z", uvVersion: "0.13.7", pipResult }) as Analysis
const projectOf = (analysis: Analysis, exports: Export[] = []) =>
  ({ id: "ledger-service", name: "ledger-service", ecosystem: "pip", pipTarget: target, analyses: [analysis], exports }) as unknown as Project

const withNoWheel = resultOf([...PACKAGES, NO_WHEEL].sort((a, b) => a.name.localeCompare(b.name)), {
  blocking: [{ name: "psycopg2", version: "2.9.10", kind: "source-only", detail: "source distribution only", pinnedAt: at("requirements.txt", 4) }],
})
const WRITTEN = {
  "major-jump:django": "Moved to Django 5.1 in branch django-5, all tests green",
  "cve-without-fix:ecdsa": "Only verifies signatures from our own HSM; never signs",
  "yanked:requests": "Our client tests run on 2.32.0; the move to 2.32.3 is #214",
}

function renderReview(result: PipAnalysisResult, reasons?: Record<string, string>, yankedRule?: "reason" | "refuse", exports: Export[] = []) {
  const analysis = analysisOf(result)
  if (reasons) sessionStorage.setItem(`sealift:reasons:${analysis.id}`, JSON.stringify(reasons))
  const onNavigateStep = vi.fn()
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  if (yankedRule) client.setQueryData(["instance"], { policy: { review: { proposeOtherMajors: false, majorJump: "reason", cveWithoutFix: "reason", yanked: yankedRule } } })
  const on = (exports: Export[]) => (
    <QueryClientProvider client={client}>
      <PipReviewScreen project={projectOf(analysis, exports)} analysis={analysis} onNavigateStep={onNavigateStep} />
    </QueryClientProvider>
  )
  const view = render(on(exports))
  // The project as it reads again later, the analysis unchanged.
  return { onNavigateStep, exportsRead: (later: Export[]) => view.rerender(on(later)) }
}

const seal = () => screen.getByRole("button", { name: /^Seal/ })

beforeEach(() => {
  cleanup()
  sessionStorage.clear()
  router.navigate.mockReset()
  router.search = {}
  vi.mocked(queueExport).mockReset()
  vi.mocked(getProject).mockReset()
  vi.mocked(checkReview).mockReset().mockResolvedValue(checked())
  vi.mocked(queueAnalysis).mockReset()
  vi.mocked(setPipPython).mockReset()
  vi.mocked(resolveSelection).mockReset().mockImplementation(async (_, __, selection) => ({ key: "k1", selection, state: "running", started: "2026-12-05T10:00:00Z" }))
  // Resolved at the first read, with no set of its own, so the review reads the proposal's set.
  vi.mocked(getSelection).mockReset().mockImplementation(async () => ({ key: "k1", selection: { jinja2: "3.1.5" }, state: "resolved", started: "2026-12-05T10:00:00Z" }))
})

function checked(more: Partial<ReviewCheck> = {}): ReviewCheck {
  return { ready: true, needs: [], refusals: [], reasonProblems: [], signed: { added: [], moves: [], peers: [] }, ...more }
}

describe("a pin the index does not hold", () => {
  const REDIS = pkg("redis", "9.9.9", { pinnedAt: at("requirements.txt", 8), wheel: undefined })
  const notOnIndex = resultOf([...PACKAGES, REDIS].sort((a, b) => a.name.localeCompare(b.name)), {
    blocking: [{ name: "redis", version: "9.9.9", kind: "missing", detail: "", registry: "pypi.org", pinnedAt: at("requirements.txt", 8) }],
    missing: { dependencies: [{ name: "redis", version: "9.9.9", registry: "pypi.org", direct: true }], count: 1, direct: 7, offered: true },
  })

  it("shows Not on the host and Analyse without in the red block", async () => {
    vi.mocked(queueAnalysis).mockResolvedValue({ id: "20261202T120000Z" } as Analysis)
    renderReview(notOnIndex, WRITTEN)
    const block = screen.getByRole("region", { name: "1 package not on pypi.org" })
    expect(within(block).getByText("Not on pypi.org")).toBeInTheDocument()
    expect(within(block).queryByText(/no wheel/)).not.toBeInTheDocument()
    expect(within(block).getByRole("button", { name: "Replace files" })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    fireEvent.click(within(block).getByRole("button", { name: "Analyse without redis" }))
    await waitFor(() => expect(queueAnalysis).toHaveBeenCalledWith("ledger-service", ID, ["redis"]))
    await waitFor(() => expect(router.navigate).toHaveBeenCalledWith({ to: "/crossings/$projectId", params: { projectId: "ledger-service" }, search: { analysis: "20261202T120000Z" } }))
    expect(screen.queryByText(/leave out/i)).not.toBeInTheDocument()
  })

  it("words Seal's cause for a pin not on the index as a dependency the archive will not carry", () => {
    renderReview(notOnIndex, WRITTEN)
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(screen.getByText("Opens once redis is not in the archive, with a reason.")).toBeInTheDocument()
    expect(screen.queryByText(/redis ha(?:s|ve) a wheel/)).not.toBeInTheDocument()
  })

  it("names a pin with no wheel and a pin not on the index apart in Seal's cause", () => {
    renderReview({ ...notOnIndex, packages: [...notOnIndex.packages, NO_WHEEL], blocking: [...withNoWheel.blocking, ...notOnIndex.blocking] }, WRITTEN)
    expect(screen.getByText("Opens once psycopg2 has a wheel for the target and redis is not in the archive, with a reason.")).toBeInTheDocument()
  })

  it("offers no Analyse without when the analysis does not offer it", () => {
    renderReview({ ...notOnIndex, missing: { ...notOnIndex.missing!, offered: false } }, WRITTEN)
    const block = screen.getByRole("region", { name: "1 package not on pypi.org" })
    expect(within(block).getByRole("button", { name: "Replace files" })).toBeInTheDocument()
    expect(within(block).queryByRole("button", { name: /Analyse without/ })).not.toBeInTheDocument()
  })

  it("keeps Publishes no file for this version for a version listed with no file", () => {
    renderReview({ ...notOnIndex, blocking: [{ ...notOnIndex.blocking[0], kind: "no-files", registry: undefined }], missing: undefined }, WRITTEN)
    const block = screen.getByRole("region", { name: /with no wheel for the target/ })
    expect(within(block).getByText("Publishes no file for this version.")).toBeInTheDocument()
    expect(within(block).queryByText(/Not on/)).not.toBeInTheDocument()
    expect(within(block).queryByRole("button", { name: /Analyse without/ })).not.toBeInTheDocument()
  })

  it("opens Seal only when the server's check answers ready", async () => {
    let answer: (check: ReviewCheck) => void = () => undefined
    vi.mocked(checkReview).mockImplementation(() => new Promise((resolve) => (answer = resolve)))
    const without = [{ name: "redis", version: "9.9.9", registry: "pypi.org", direct: true }]
    const need = (covered: boolean) => ({ kind: "missing", dependencies: ["redis"], version: "9.9.9", covered })
    renderReview({ ...resultOf(PACKAGES), without }, WRITTEN)
    await waitFor(() => expect(checkReview).toHaveBeenCalled())
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    answer(checked({ ready: false, needs: [need(false)] }))
    const band = await screen.findByRole("group", { name: /^Not in this archive/ })
    expect(within(band).getByText("Not on pypi.org")).toBeInTheDocument()
    expect(seal()).toHaveAccessibleDescription("Opens once redis has a reason.")
    vi.mocked(checkReview).mockResolvedValue(checked({ needs: [need(true)] }))
    fireEvent.click(within(band).getByRole("button", { name: "Decide redis" }))
    const panel = await screen.findByRole("dialog")
    expect(within(panel).getByText("redis 9.9.9 is not on pypi.org. The archive does not carry it.")).toBeInTheDocument()
    expect(within(panel).getByText("Not in this archive")).toBeInTheDocument()
    for (const label of ["Release", "Newest version", "Publisher"]) expect(within(panel).queryByText(label)).not.toBeInTheDocument()
    fireEvent.change(within(panel).getByRole("textbox"), { target: { value: "The vendor ships it on its own key." } })
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    expect(vi.mocked(checkReview).mock.calls.at(-1)![2].reasons).toContainEqual({ kind: "missing", dependencies: ["redis"], text: "The vendor ships it on its own key." })
  })

  // The check as the export answers a set without redis: its reason covers the need once sent.
  const missingNeed = (covered: boolean) => ({ kind: "missing", dependencies: ["redis"], version: "9.9.9", covered })
  const answered = (req: { reasons?: { kind: string }[] }) =>
    req.reasons?.some((r) => r.kind === "missing") ? checked({ needs: [missingNeed(true)] }) : checked({ ready: false, needs: [missingNeed(false)] })
  const withoutRedis = { ...resultOf(PACKAGES), without: [{ name: "redis", version: "9.9.9", registry: "pypi.org", direct: true }] }
  const recorded = { ...WRITTEN, "missing:redis": "The vendor ships it on its own key." }

  it("locks Seal again while the check of a changed reason is on its way", async () => {
    vi.mocked(checkReview).mockImplementation(async (_p, _a, req) => answered(req))
    renderReview(withoutRedis, recorded)
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    // The previous answer, ready, stays on screen while the next one is asked.
    let answer = () => {}
    vi.mocked(checkReview).mockImplementation((_p, _a, req) => new Promise((resolve) => (answer = () => resolve(answered(req)))))
    const asked = vi.mocked(checkReview).mock.calls.length
    fireEvent.click(screen.getByRole("button", { name: "Change redis" }))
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
    renderReview(withoutRedis, recorded)
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    const asked = vi.mocked(checkReview).mock.calls.length
    onlineManager.setOnline(false)
    try {
      fireEvent.click(screen.getByRole("button", { name: "Change redis" }))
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

describe("the pip review's head", () => {
  it("titles what needs you with Known CVEs before and after", () => {
    renderReview(withNoWheel)
    expect(screen.getByRole("heading", { level: 1, name: "4 things need you" })).toBeDefined()
    const known = document.querySelector("[data-known-cves]") as HTMLElement
    // Before: django's and pillow's previous CVEs and ecdsa's; after: ecdsa's.
    expect(known.textContent).toMatch(/Known CVEs\s*3\s*to\s*1/)
    expect(screen.getByText(/Python/).textContent).toMatch(/Python 3\.11\.2 · linux x86_64 · glibc 2\.28/)
  })

  it("shows a count only with no previous crossing", () => {
    // future's CVE with no fix waits for a reason, so the page reads Review, not Ready.
    renderReview(resultOf([pkg("ecdsa", "0.19.1", { cves: [finding("CVE-2024-23342", "HIGH", ["0.20.0"])] }), pkg("future", "1.0.0", { cves: [finding("CVE-2024-1001", "MEDIUM")] })], { previous: undefined }))
    const known = document.querySelector("[data-known-cves]") as HTMLElement
    expect(known.textContent).toMatch(/Known CVEs\s*2/)
    expect(known.textContent).not.toMatch(/ to /)
    expect(screen.getByRole("button", { name: /^1 package with a fix in a newer release/ })).toBeDefined()
    expect(screen.queryByRole("button", { name: /unchanged/ })).toBeNull()
  })

  it("places one info button per term at its first place", () => {
    renderReview(withNoWheel)
    fireEvent.click(screen.getByRole("button", { name: /^1 pin changed/ }))
    for (const name of ["What a CVE is", "What a severity is", "What a major jump is", "What a yanked release is", "What a wheel is"]) {
      expect(screen.getAllByRole("button", { name })).toHaveLength(1)
    }
    expect(screen.queryByRole("button", { name: "What the target is" })).toBeNull()
    const noWheel = screen.getByRole("region", { name: /no wheel for the target/ })
    expect(within(noWheel).getByRole("button", { name: "What a wheel is" })).toBeDefined()
    expect(screen.getByRole("button", { name: "What a CVE is" }).closest("[data-known-cves]")).not.toBeNull()
  })
})

describe("what holds Seal", () => {
  it("draws the no-wheel block with what the index publishes and Replace files", () => {
    renderReview(withNoWheel)
    const block = screen.getByRole("region", { name: "1 package with no wheel for the target" })
    expect(within(block).getByText("psycopg2")).toBeDefined()
    expect(within(block).getByText("2.9.10")).toBeDefined()
    expect(within(block).getByText("requirements.txt, line 4")).toBeDefined()
    expect(within(block).getByText("Publishes a source distribution only.")).toBeDefined()
    fireEvent.click(within(block).getByRole("button", { name: "Replace files" }))
    expect(router.navigate).toHaveBeenCalledWith({ to: "/update", search: { from: "ledger-service" } })
  })

  it("says the Python a blocked pin's wheels need in the no-wheel block", () => {
    renderReview({ ...withNoWheel, blocking: [{ name: "psycopg2", version: "2.9.10", kind: "requires-python", detail: "wheels that need Python >=3.11.5, and the target runs 3.11.2", requiresPython: ">=3.11.5", lowestPython: "3.11.5", pinnedAt: at("requirements.txt", 4) }] })
    const block = screen.getByRole("region", { name: "1 package with no wheel for the target" })
    expect(within(block).getByText("Needs Python >=3.11.5, the target runs 3.11.2.")).toBeDefined()
    expect(block.textContent).not.toMatch(/other platforms/)
  })

  it("draws three reason bands", () => {
    renderReview(withNoWheel)
    const reasons = screen.getByRole("region", { name: "Reasons" })
    expect(within(reasons).getByRole("group", { name: "1 major jump" })).toBeDefined()
    expect(within(reasons).getByRole("group", { name: "1 known CVE with no fixed version" })).toBeDefined()
    const yanked = within(reasons).getByRole("group", { name: "1 yanked release" })
    expect(within(yanked).getByText("requirements.txt, line 6")).toBeDefined()
    expect(within(reasons).getAllByText("Reason missing")).toHaveLength(3)
    expect(within(reasons).getByRole("button", { name: "Jump django" })).toBeDefined()
    expect(within(reasons).getByRole("button", { name: "Decide ecdsa" })).toBeDefined()
    expect(within(reasons).getByRole("button", { name: "Decide requests" })).toBeDefined()
  })

  it("counts the reasons carried in each band head", () => {
    renderReview(resultOf(PACKAGES), WRITTEN)
    const reasons = screen.getByRole("region", { name: "Reasons" })
    expect(within(reasons).getByRole("group", { name: "1 yanked release, carried with 1 reason" })).toBeDefined()
    expect(within(reasons).getByText(`“${WRITTEN["yanked:requests"]}”`)).toBeDefined()
    expect(within(reasons).getByRole("button", { name: "Change requests" })).toBeDefined()
  })

  it("keeps Seal disabled and names every package that waits, wheels first", () => {
    renderReview(withNoWheel, WRITTEN)
    expect(seal().getAttribute("aria-disabled")).toBe("true")
    expect(screen.getByText("Opens once psycopg2 has a wheel for the target.")).toBeDefined()
    fireEvent.click(seal())
    expect(queueExport).not.toHaveBeenCalled()
    cleanup()
    sessionStorage.clear()
    renderReview(resultOf(PACKAGES))
    expect(seal().getAttribute("aria-disabled")).toBe("true")
    expect(screen.getByText("Opens once django, ecdsa and requests have a reason.")).toBeDefined()
  })

  it("states a yanked release refused by the instance before Seal, with no reason to write", () => {
    renderReview(resultOf(PACKAGES), WRITTEN, "refuse")
    const reasons = screen.getByRole("region", { name: "Reasons" })
    const yanked = within(reasons).getByRole("group", { name: "1 yanked release, refused by this instance" })
    expect(within(yanked).getByText("Refused by this instance's policy")).toBeDefined()
    expect(within(reasons).queryByRole("button", { name: /requests$/ })).toBeNull()
    expect(screen.getByRole("heading", { level: 1, name: "One thing needs you" })).toBeDefined()
    expect(seal().getAttribute("aria-disabled")).toBe("true")
    expect(screen.getByText("This instance refuses every yanked release: requests cannot cross.")).toBeDefined()
    fireEvent.click(seal())
    expect(queueExport).not.toHaveBeenCalled()
  })

  it("never reads Ready while a package has no wheel", () => {
    renderReview(withNoWheel, WRITTEN)
    expect(screen.getByRole("heading", { level: 1, name: "One thing needs you" })).toBeDefined()
    expect(screen.queryByText("Ready to seal")).toBeNull()
    expect(screen.queryByRole("region", { name: /^Wheels for/ })).toBeNull()
    expect(seal().getAttribute("aria-disabled")).toBe("true")
  })

  it("sends an empty selection and the reasons shown, word for word", async () => {
    vi.mocked(queueExport).mockResolvedValue({ id: "20261125T092000Z", projectId: "ledger-service", analysisId: ID, state: "queued", createdAt: "2026-11-25T09:20:00Z" } as Export)
    // A reason as typed, spaces around it included: the row shows it and the request sends it the same way.
    const typed = { ...WRITTEN, "yanked:requests": "  Our client tests run on 2.32.0; the move to 2.32.3 is #214  " }
    const { onNavigateStep } = renderReview(resultOf(PACKAGES), typed)
    expect(screen.getByRole("heading", { level: 1, name: "Ready to seal" })).toBeDefined()
    const shown = Array.from(document.querySelectorAll("[data-reason-row] p"))
      .map((p) => p.textContent ?? "")
      .filter((text) => text.startsWith("“"))
      .map((text) => text.slice(1, -1))
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(onNavigateStep).toHaveBeenCalledWith("export"))
    expect(queueExport).toHaveBeenCalledWith("ledger-service", ID, {
      selection: {},
      includeProject: false,
      reasons: [
        { kind: "major-jump", dependencies: ["django"], text: WRITTEN["major-jump:django"] },
        { kind: "cve-without-fix", dependencies: ["ecdsa"], text: WRITTEN["cve-without-fix:ecdsa"] },
        { kind: "yanked", dependencies: ["requests"], text: WRITTEN["yanked:requests"] },
      ],
    })
    expect(vi.mocked(queueExport).mock.calls[0][2].reasons?.map((reason) => reason.text)).toEqual(shown)
  })
})

const GUNICORN = pkg("gunicorn", "22.0.0", { pinnedAt: at("requirements.txt", 8), cves: [finding("CVE-2024-6827", "HIGH", ["23.0.0"])], previous: same("22.0.0", [finding("CVE-2024-6827", "HIGH", ["23.0.0"])]) })
const READY = resultOf([...PACKAGES, GUNICORN].sort((a, b) => a.name.localeCompare(b.name)))

describe("Ready to seal", () => {
  it("reads Ready to seal once nothing needs you", async () => {
    renderReview(READY, WRITTEN)
    expect(screen.getByRole("heading", { level: 1, name: "Ready to seal" })).toBeDefined()
    expect(screen.getByText("pins in", { exact: false })).toHaveTextContent("6 pins in 2 requirements files")
    const known = screen.getByRole("region", { name: "Known CVEs" })
    expect(known.querySelector("[data-total]")).toHaveTextContent(/^2$/)
    expect(known).not.toHaveTextContent(" to ")
    expect(document.querySelector("[data-known-cves]")).toBeNull()
    // The packages that keep a CVE a newer release fixes, each with that release.
    const keep = screen.getByRole("region", { name: "1 package keeps known CVEs a newer release fixes" })
    const row = within(keep).getByText("gunicorn").closest("li") as HTMLElement
    expect(row).toHaveTextContent("22.0.0")
    expect(row).toHaveTextContent("CVE-2024-6827")
    expect(row).toHaveTextContent(/fixed in\s*23\.0\.0/)
    expect(screen.getByRole("region", { name: /^Wheels for Python 3\.11\.2/ })).toBeDefined()
    // Ready shows no group of the set: Review keeps them.
    expect(document.querySelector("[data-group]")).toBeNull()
    await waitFor(() => expect(seal().getAttribute("aria-disabled")).toBeNull())
    const actions = seal().parentElement as HTMLElement
    expect(actions).toHaveClass("justify-end")
    for (const name of ["What a CVE is", "What a severity is", "What a wheel is", "What a major jump is", "What a yanked release is"]) {
      expect(screen.getAllByRole("button", { name })).toHaveLength(1)
    }
    expect(known).toContainElement(screen.getByRole("button", { name: "What a severity is" }))
    expect(screen.getByRole("region", { name: /^Wheels for/ })).toContainElement(screen.getByRole("button", { name: "What a wheel is" }))
  })

  it("shows each reason as it will be signed with Change", () => {
    renderReview(READY, WRITTEN)
    const reasons = screen.getByRole("region", { name: "Reasons" })
    for (const [key, text] of Object.entries(WRITTEN)) {
      const name = key.split(":")[1]
      const row = within(reasons).getByText(`“${text}”`).closest("[data-reason-row]") as HTMLElement
      expect(within(row).getByRole("button", { name: `Change ${name}` })).toBeDefined()
    }
    expect(within(reasons).queryByText("Reason missing")).toBeNull()
  })

  it("names the refusing rule and its packages when the server refuses Seal", async () => {
    const detail = "jobs: review.majorJump is refuse: django 4.2.16 to 5.1.4 is a major jump and cannot cross; review.yanked is refuse: requests 2.32.0 is yanked on the index and cannot cross"
    vi.mocked(queueExport).mockRejectedValue(new ProblemError(409, { type: "about:blank", title: "queue export", status: 409, detail }))
    renderReview(READY, WRITTEN)
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    const alert = await screen.findByRole("alert")
    const jump = within(alert).getByText("This instance refuses every major jump").closest("[data-refusal]") as HTMLElement
    expect(within(jump).getByText("django")).toBeDefined()
    expect(within(jump).getByText("4.2.16 to 5.1.4")).toBeDefined()
    expect(jump).toHaveTextContent("1 package")
    const yanked = within(alert).getByText("This instance refuses every yanked release").closest("[data-refusal]") as HTMLElement
    expect(within(yanked).getByText("requests")).toBeDefined()
    expect(within(yanked).getByText("2.32.0")).toBeDefined()
    expect(alert).not.toHaveTextContent("review.majorJump")
    expect(alert).not.toHaveTextContent("jobs:")
    fireEvent.click(within(alert).getByRole("button", { name: "Replace files" }))
    expect(router.navigate).toHaveBeenCalledWith({ to: "/update", search: { from: "ledger-service" } })
  })

  it("lists the reasons the server did not take", async () => {
    const detail = "django 4.2.16 to 5.1.4 is a major jump and needs a reason; reason 3 (yanked) repeats the reason for requests"
    vi.mocked(queueExport).mockRejectedValue(new ProblemError(400, { type: "about:blank", title: "invalid export reasons", status: 400, detail }))
    renderReview(READY, WRITTEN)
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    const alert = await screen.findByRole("alert")
    expect(within(alert).getByText("The server did not take these reasons")).toBeDefined()
    expect(within(alert).getByText("django 4.2.16 to 5.1.4 is a major jump and needs a reason")).toBeDefined()
    expect(within(alert).getByText("reason 3 (yanked) repeats the reason for requests")).toBeDefined()
  })

})

describe("the groups", () => {
  it("opens a group with Pinned in and Wheel", () => {
    renderReview(withNoWheel)
    const head = screen.getByRole("button", { name: /^1 pin changed/ })
    expect(head.textContent).toContain("1 known CVE fixed")
    fireEvent.click(head)
    const table = screen.getByRole("table")
    const columns = within(table).getAllByRole("columnheader").map((th) => th.textContent)
    expect(columns).toEqual(["Package", "Version", "Pinned in", "Known CVEs fixed", "Wheel"])
    const row = within(table).getByText("pillow").closest("tr") as HTMLElement
    // At 1024 px "requirements.txt, line 7" wrapped mid-place: the line sits muted below its file.
    const file = within(row).getByText("requirements.txt")
    expect(file.className).toContain("whitespace-nowrap")
    expect(within(row).getByText("line 7").className).toContain("text-muted")
    expect(within(row).getByText("x86_64")).toBeDefined()
    expect(row.querySelector("[data-version-change]")?.textContent).toMatch(/10\.2\.0\s*to\s*10\.4\.0/)
    fireEvent.click(screen.getByRole("button", { name: /^1 package unchanged/ }))
    const idna = screen.getByText("idna").closest("tr") as HTMLElement
    expect(within(idna).getByText("dependency")).toBeDefined()
    expect(within(idna).getByText("any")).toBeDefined()
  })

  it("lists the first 12 rows of the worst case, then all of them", () => {
    const many = Array.from({ length: 1284 }, (_, i) => pkg(`ingest-lib-${String(i).padStart(4, "0")}`, "1.0.0", { previous: same("1.0.0") }))
    // ecdsa's CVE with no fix keeps the page on Review, where the groups show.
    const ecdsa = pkg("ecdsa", "0.19.1", { cves: [finding("CVE-2024-23342", "HIGH")], previous: same("0.19.1", [finding("CVE-2024-23342", "HIGH")]) })
    renderReview(resultOf([...many, ecdsa, pkg("pandas-stubs", "2.2.3.241126", { previous: same("1.5.3.230321") })]))
    fireEvent.click(screen.getByRole("button", { name: /^1,284 packages unchanged/ }))
    const group = screen.getByRole("button", { name: /^1,284 packages unchanged/ }).closest("[data-group]") as HTMLElement
    expect(within(group).getAllByRole("row")).toHaveLength(13)
    fireEvent.click(within(group).getByRole("button", { name: "Show all 1,284 packages" }))
    expect(within(group).getAllByRole("row")).toHaveLength(1285)
    fireEvent.click(screen.getByRole("button", { name: /^1 pin changed/ }))
    expect(document.querySelector("[data-group=changed] [data-version-change]")?.textContent).toMatch(/1\.5\.3\.230321\s*to\s*2\.2\.3\.241126/)
  })
})

describe("a pip analysis 0.7.0 recorded", () => {
  const legacy = {
    target,
    files: ["requirements.txt"],
    packages: [
      { name: "jinja2", version: "3.1.4", files: [], wheel: wheel("jinja2", "3.1.4"), cves: [{ id: "CVE-2024-56201", severity: "MEDIUM", fixedVersions: ["3.1.5"], title: "jinja2: sandbox breakout" }] },
      { name: "requests", version: "2.32.0", files: ["requirements.txt"], wheel: wheel("requests", "2.32.0"), cves: [] },
    ],
    blocking: [],
    warnings: ["requests==2.32.0 is yanked on the index: Yanked due to conflicts with CVE-2024-35195 mitigation"],
  } as PipAnalysisResult

  it("shows the warnings of a 0.7.0 analysis", () => {
    renderReview(legacy)
    expect(screen.getByText("requests==2.32.0 is yanked on the index: Yanked due to conflicts with CVE-2024-35195 mitigation")).toBeDefined()
    expect(screen.queryByRole("region", { name: "Reasons" })).toBeNull()
    expect(screen.getByRole("heading", { level: 1, name: "Ready to seal" })).toBeDefined()
    // 0.7.0 recorded files, never lines: requests is the one pin.
    expect(screen.getByText("pin in", { exact: false })).toHaveTextContent("1 pin in 1 requirements file")
    expect(within(screen.getByRole("region", { name: "1 package keeps known CVEs a newer release fixes" })).getByText("jinja2")).toBeDefined()
  })

  it("reads Pinned in from the files of a 0.7.0 analysis", () => {
    const ecdsa = { name: "ecdsa", version: "0.19.1", files: ["requirements.txt"], wheel: wheel("ecdsa", "0.19.1"), cves: [{ id: "CVE-2024-23342", severity: "HIGH", fixedVersions: [] }] }
    renderReview({ ...legacy, packages: [...legacy.packages, ecdsa] })
    expect(screen.getByRole("heading", { level: 1, name: "One thing needs you" })).toBeDefined()
    fireEvent.click(screen.getByRole("button", { name: /^1 package$/ }))
    const row = screen.getByText("requests").closest("tr") as HTMLElement
    expect(within(row).getByText("requirements.txt")).toBeDefined()
  })
})

describe("the panels on the pip review", () => {
  it("records a yanked reason into its row", async () => {
    renderReview(resultOf(PACKAGES))
    fireEvent.click(screen.getByRole("button", { name: "Decide requests" }))
    const dialog = await screen.findByRole("dialog")
    fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: "Client tests pin 2.32.0" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull())
    expect(screen.getByText("“Client tests pin 2.32.0”")).toBeDefined()
    expect(screen.getByText("Opens once django and ecdsa have a reason.")).toBeDefined()
  })

  it("sends Replace files from Jump to a new crossing of the project", async () => {
    renderReview(resultOf(PACKAGES))
    fireEvent.click(screen.getByRole("button", { name: "Jump django" }))
    const dialog = await screen.findByRole("dialog")
    fireEvent.click(within(dialog).getByRole("button", { name: "Replace files" }))
    expect(router.navigate).toHaveBeenCalledWith({ to: "/update", search: { from: "ledger-service" } })
  })
})

describe("package names", () => {
  it("shows the spelling the requirements file declares", async () => {
    const declared = resultOf([
      pkg("django", "5.1.4", { declared: "Django", pinnedAt: at("requirements.txt", 3), previous: { version: "4.2.16", cves: [], majorJump: true } }),
      pkg("pillow", "10.4.0", { declared: "Pillow", pinnedAt: at("requirements.txt", 7), previous: same("10.4.0") }),
      pkg("sqlalchemy", "2.0.36", { declared: "SQLAlchemy", pinnedAt: at("requirements.txt", 8), previous: same("2.0.36") }),
    ])
    renderReview(declared)
    expect(screen.getByText("Opens once Django has a reason.")).toBeDefined()
    fireEvent.click(screen.getByRole("button", { name: /unchanged/ }))
    expect(screen.getByText("Pillow")).toBeDefined()
    expect(screen.getByText("SQLAlchemy")).toBeDefined()
    expect(screen.queryByText("pillow")).toBeNull()
    fireEvent.click(screen.getByRole("button", { name: "Jump Django" }))
    const dialog = await screen.findByRole("dialog")
    expect(within(dialog).getByText("Django", { selector: "p" })).toBeDefined()
  })
})

describe("the crossing route for pip", () => {
  const renderCrossing = () => {
    const Crossing = (Route as unknown as { options: { component: ComponentType } }).options.component
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <Crossing />
      </QueryClientProvider>,
    )
  }
  const sealedExport = { id: "20261125T092000Z", projectId: "ledger-service", analysisId: ID, state: "done", createdAt: "2026-11-25T09:20:00Z" } as Export

  it("opens the pip review on a sealed crossing when the address names the review step", async () => {
    vi.mocked(getProject).mockResolvedValue(projectOf(analysisOf(resultOf(PACKAGES)), [sealedExport]))
    router.search = { step: "review" }
    renderCrossing()
    expect(await screen.findByRole("heading", { level: 1, name: "3 things need you" })).toBeDefined()
    expect(screen.queryByText("export screen")).toBeNull()
  })

  it("shows no CVE figure on a failed analysis opened at its review", async () => {
    const failed = { ...analysisOf(resultOf(PACKAGES)), state: "failed" } as Analysis
    vi.mocked(getProject).mockResolvedValue(projectOf(failed))
    router.search = { step: "review" }
    renderCrossing()
    expect(await screen.findByText("This analysis did not finish, so there is nothing to review.")).toBeDefined()
    expect(screen.queryByText("Known CVEs")).toBeNull()
    expect(screen.queryByRole("button", { name: /^Seal/ })).toBeNull()
  })

  it("keeps the no-wheel block on a failed analysis that carries one", async () => {
    const failed = { ...analysisOf(withNoWheel), state: "failed" } as Analysis
    vi.mocked(getProject).mockResolvedValue(projectOf(failed))
    router.search = { step: "review" }
    renderCrossing()
    expect(await screen.findByRole("region", { name: "1 package with no wheel for the target" })).toBeDefined()
    expect(screen.queryByText("Known CVEs")).toBeNull()
  })

  it("sends an earlier review address on a failed analysis to the same screen", async () => {
    const beforeLoad = (RootRoute as unknown as { options: { beforeLoad: (ctx: { location: { pathname: string; search: object } }) => void } }).options.beforeLoad
    let sent: unknown
    try {
      beforeLoad({ location: { pathname: "/sessions/ledger-service/review", search: {} } })
    } catch (thrown) {
      sent = thrown
    }
    expect(sent).toMatchObject({ to: "/crossings/$projectId", params: { projectId: "ledger-service" }, search: { step: "review" } })
    const failed = { ...analysisOf(resultOf(PACKAGES)), state: "failed" } as Analysis
    vi.mocked(getProject).mockResolvedValue(projectOf(failed))
    router.search = (sent as { search: Record<string, string> }).search
    renderCrossing()
    expect(await screen.findByText("This analysis did not finish, so there is nothing to review.")).toBeDefined()
    expect(screen.queryByText("Known CVEs")).toBeNull()
  })

  it("lists the files and target on the crossing's Check", async () => {
    vi.mocked(getProject).mockResolvedValue(projectOf(analysisOf(resultOf(PACKAGES))))
    router.search = { step: "check" }
    renderCrossing()
    expect(await screen.findByRole("heading", { level: 1, name: "Update ledger-service" })).toBeDefined()
    expect(screen.getByText("2 requirements files")).toBeDefined()
    expect(screen.getByText("requirements.txt")).toBeDefined()
    expect(screen.getByText("constraints.txt")).toBeDefined()
    expect(screen.getByText(/pip · Python/).textContent).toMatch(/pip · Python 3\.11\.2 · linux x86_64 · glibc 2\.28/)
    expect(screen.getByRole("button", { name: "What the target is" })).toBeDefined()
  })
})

describe("sortVersions", () => {
  it("orders fixed-in versions by version, not by string", () => {
    expect(sortVersions(["1.26.5", "2.0.6", "1.26.17", "2.6.0", "2.0.7", "1.26.18"])).toEqual(["1.26.5", "1.26.17", "1.26.18", "2.0.6", "2.0.7", "2.6.0"])
    expect(sortVersions(["2.0.0", "2.0.0rc1", "10.1", "9.0"])).toEqual(["2.0.0rc1", "2.0.0", "9.0", "10.1"])
  })
})

describe("the pip Review while the instance prepares its tools", () => {
  const WAIT = "This instance is still preparing its tools"
  const preparing = () => new ProblemError(409, { type: "tools-missing", title: "tools not ready", status: 409, detail: "the start has not prepared every tool yet; missing lists what it waits for", missing: ["uv"] })

  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    Element.prototype.scrollIntoView = vi.fn()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it("titles the wait, names what it waits for and keeps Seal disabled", async () => {
    vi.mocked(checkReview).mockRejectedValue(preparing())
    renderReview(READY, WRITTEN)
    expect(await screen.findByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(screen.queryByText("Ready to seal")).not.toBeInTheDocument()
    expect(screen.getByRole("alert")).toHaveTextContent("Waiting for uv.")
    expect(screen.queryByText(/tools not ready|missing lists/)).not.toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    expect(seal()).toHaveAccessibleDescription("Opens once its tools are ready.")
  })

  it("asks again every 5 seconds and opens on the next answer", async () => {
    vi.mocked(checkReview).mockRejectedValue(preparing())
    renderReview(READY, WRITTEN)
    await screen.findByRole("heading", { level: 1, name: WAIT })
    const asked = vi.mocked(checkReview).mock.calls.length
    await vi.advanceTimersByTimeAsync(4_000)
    expect(checkReview).toHaveBeenCalledTimes(asked)
    vi.mocked(checkReview).mockResolvedValue(checked())
    await vi.advanceTimersByTimeAsync(1_000)
    expect(await screen.findByRole("heading", { level: 1, name: "Ready to seal" })).toBeInTheDocument()
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
  })

  it("enters the wait when Seal meets the tools being prepared", async () => {
    renderReview(READY, WRITTEN)
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    vi.mocked(queueExport).mockRejectedValue(preparing())
    vi.mocked(checkReview).mockRejectedValue(preparing())
    fireEvent.click(seal())
    expect(await screen.findByRole("heading", { level: 1, name: WAIT })).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })
})

describe("signals on a pip update", () => {
  it("keeps the pip Review short of ready while a refusal alone stands", async () => {
    const refusal = "OSV malicious packages lists attrs 24.2.0 as MAL-2026-1234"
    vi.mocked(checkReview).mockResolvedValue(checked({ ready: false, refusals: [refusal] }))
    renderReview(READY, WRITTEN)
    expect(await screen.findByRole("heading", { level: 1, name: "One thing needs you" })).toBeInTheDocument()
    expect(screen.queryByRole("heading", { level: 1, name: "Ready to seal" })).not.toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Known CVEs" })).not.toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })
  it("shows the Signals band for a pip update", async () => {
    const roles = { kind: "new-publisher" as const, seen: "2026-12-02", source: { kind: "registry", host: "pypi.org" }, facts: { roles: [{ user: "attrs-release", role: "Maintainer" }], recorded: [{ user: "hynek", role: "Owner" }] } }
    const result = resultOf(PACKAGES, {
      signals: [{ name: "attrs", version: "24.2.0", direct: true, published: "2026-11-30T09:00:00Z", signals: [roles] }],
      signalsChecked: { day: "2026-12-02", registry: "pypi.org", osv: "api.osv.dev", lists: [] },
    })
    const need = (covered: boolean) => ({ kind: "signal", dependencies: ["attrs@24.2.0"], version: "24.2.0", covered })
    vi.mocked(checkReview).mockImplementation(async (_p, _a, req) =>
      req.reasons?.some((r) => r.kind === "signal") ? checked({ needs: [need(true)] }) : checked({ ready: false, needs: [need(false)] }),
    )
    renderReview(result, WRITTEN)
    const band = await screen.findByRole("group", { name: /^1 signal in 1 of 6 packages/ })
    expect(within(band).getByText("New role for attrs-release (Maintainer); the last crossing recorded hynek.")).toBeInTheDocument()
    expect(within(band).getByText(/Published .* on PyPI/)).toBeInTheDocument()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    fireEvent.click(within(band).getByRole("button", { name: "Decide attrs" }))
    const panel = await screen.findByRole("dialog")
    fireEvent.change(within(panel).getByRole("textbox"), { target: { value: "The project added a release account." } })
    fireEvent.click(within(panel).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(vi.mocked(checkReview).mock.calls.at(-1)![2].reasons).toContainEqual({ kind: "signal", dependencies: ["attrs@24.2.0"], text: "The project added a release account." }))
  })
})

// A ranked update with public packages and invented counts: django, certifi and jinja2 move inside their
// line, urllib3 stays on 1.26 with 2.5.0 as its jump, idna and requests have nothing better, orjson keeps
// a CVE whose fix has no wheel for the target, and requests pulls in charset-normalizer, which moves.
describe("a review on the proposed versions", () => {
  type Pin = NonNullable<PipAnalysisResult["pins"]>[number]
  const placed = (name: string, version: string, file: string, line: number, more: Partial<PipPackage> = {}) => pkg(name, version, { files: [file], pinnedAt: at(file, line), ...more })
  const ORJSON = { ...finding("CVE-2024-27454", "MEDIUM", ["3.9.15"]), noWheelFix: { version: "3.9.15", publishes: "other-platforms" as const } }
  const URLLIB3 = [finding("CVE-2025-50181", "HIGH", ["2.5.0"])]
  const written = [
    placed("certifi", "2023.7.22", "constraints.txt", 4, { cves: [finding("CVE-2024-39689", "LOW", ["2024.7.4"])] }),
    pkg("charset-normalizer", "2.0.12", { files: [] }),
    placed("django", "4.2.11", "requirements.txt", 2, { declared: "Django", cves: [finding("CVE-2024-45230", "HIGH", ["4.2.16"]), finding("CVE-2024-42005", "CRITICAL", ["4.2.15"])] }),
    placed("idna", "3.7", "constraints.txt", 3),
    placed("jinja2", "3.0.3", "requirements.txt", 4, { declared: "Jinja2", cves: [finding("CVE-2024-56201", "MEDIUM", ["3.1.5"]), finding("CVE-2025-27516", "MEDIUM", ["3.1.6"])] }),
    placed("orjson", "3.9.10", "requirements.txt", 6, { cves: [ORJSON] }),
    placed("requests", "2.32.4", "requirements.txt", 3),
    placed("urllib3", "1.26.20", "requirements.txt", 5, { cves: URLLIB3 }),
  ]
  const proposedSet = [
    placed("certifi", "2024.7.4", "constraints.txt", 4),
    pkg("charset-normalizer", "3.4.2", { files: [], via: ["requests"] }),
    placed("django", "4.2.16", "requirements.txt", 2, { declared: "Django" }),
    placed("idna", "3.7", "constraints.txt", 3),
    placed("jinja2", "3.1.6", "requirements.txt", 4, { declared: "Jinja2" }),
    placed("orjson", "3.9.10", "requirements.txt", 6, { cves: [ORJSON] }),
    placed("requests", "2.32.4", "requirements.txt", 3),
    placed("urllib3", "1.26.20", "requirements.txt", 5, { cves: URLLIB3 }),
  ]
  const pin = (name: string, version: string, file: string, line: number, more: Partial<Pin> = {}): Pin => ({ name, version, places: at(file, line), candidates: [], ...more })
  const analysed = (version: string, uploaded: string, fixes: string[]) => ({ version, uploaded, key: true, analysed: true, vector: [0, 0, 0, 0, 0], fixes })
  const pins: Pin[] = [
    pin("certifi", "2023.7.22", "constraints.txt", 4, { proposed: "2024.7.4", candidates: [analysed("2024.7.4", "2024-07-04", ["CVE-2024-39689"])] }),
    pin("django", "4.2.11", "requirements.txt", 2, { proposed: "4.2.16", candidates: [analysed("4.2.16", "2024-09-03", ["CVE-2024-42005", "CVE-2024-45230"])] }),
    pin("idna", "3.7", "constraints.txt", 3),
    pin("jinja2", "3.0.3", "requirements.txt", 4, { proposed: "3.1.6", candidates: [analysed("3.1.6", "2025-03-05", ["CVE-2024-56201", "CVE-2025-27516"])] }),
    pin("orjson", "3.9.10", "requirements.txt", 6, { candidates: [{ version: "3.9.15", blocks: ["no-wheel"] }] }),
    pin("requests", "2.32.4", "requirements.txt", 3),
    pin("urllib3", "1.26.20", "requirements.txt", 5, { jump: "2.5.0", candidates: [analysed("2.5.0", "2025-06-18", ["CVE-2025-50181"])] }),
  ]
  const proposal = resultOf(written, { previous: undefined, pins, proposed: { packages: proposedSet } })

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-05T10:00:00Z") })
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it("opens on the proposal with the title Known CVEs before and after", () => {
    renderReview(proposal)
    expect(screen.getByRole("heading", { level: 1, name: "One thing needs you" })).toBeDefined()
    const known = document.querySelector("[data-known-cves]") as HTMLElement
    // Before: the set the files pin, as no crossing came before; after: the proposed set.
    expect(known.textContent).toMatch(/Known CVEs\s*7\s*to\s*2/)
    const updated = screen.getByRole("button", { name: /^3 pins updated/ })
    expect(updated).toHaveAttribute("aria-expanded", "true")
    const django = screen.getByRole("row", { name: /^Django/ })
    expect(within(django).getByText("requirements.txt:2")).toBeDefined()
    expect(django.querySelector("[data-version-change]")?.textContent).toMatch(/4\.2\.11\s*to\s*4\.2\.16/)
    expect(within(django).getByText("1 critical")).toBeDefined()
    expect(within(django).getByText("2 years")).toBeDefined()
  })

  it("sends the proposed versions of the pins it moves", async () => {
    renderReview(proposal, { "cve-without-fix:orjson": "No wheel for glibc 2.28; JSON input is our own" })
    await waitFor(() => expect(checkReview).toHaveBeenCalled())
    const request = vi.mocked(checkReview).mock.calls.at(-1)?.[2]
    expect(request?.selection).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.6"] })
    expect(request?.reasons).toEqual([{ kind: "cve-without-fix", dependencies: ["orjson"], text: "No wheel for glibc 2.28; JSON input is our own" }])
  })

  it("shows the reasons block before the groups", () => {
    renderReview(proposal)
    const reasons = screen.getByRole("region", { name: "Reasons" })
    expect(within(reasons).getByText("orjson")).toBeDefined()
    expect(within(reasons).getByText(/with no fix for the target/)).toBeDefined()
    const groups = screen.getByRole("button", { name: /^3 pins updated/ })
    expect(reasons.compareDocumentPosition(groups) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.queryByRole("row", { name: /^orjson/ })).toBeNull()
  })

  it("names the pin's place and the release that fixes it with no wheel on a reason row", () => {
    renderReview(proposal)
    const reasons = screen.getByRole("region", { name: "Reasons" })
    const row = within(reasons).getByText("orjson").closest("li") as HTMLElement
    expect(within(row).getByText("requirements.txt:6")).toBeDefined()
    expect(row.textContent).toMatch(/fixed in 3\.9\.15, no wheel for the target/)
  })

  it("names the Python the fixing release needs on a reason row", () => {
    const needsPython = { ...ORJSON, noWheelFix: { version: "3.9.15", publishes: "requires-python" as const, requiresPython: ">=3.11.5", lowestPython: "3.11.5" } }
    const swap = (list: PipPackage[]) => list.map((p) => (p.name === "orjson" ? { ...p, cves: [needsPython] } : p))
    renderReview({ ...proposal, packages: swap(proposal.packages), proposed: { ...proposal.proposed!, packages: swap(proposal.proposed!.packages) } })
    const row = within(screen.getByRole("region", { name: "Reasons" })).getByText("orjson").closest("li") as HTMLElement
    expect(row.textContent).toMatch(/fixed in 3\.9\.15, which needs Python >=3\.11\.5/)
    expect(row.textContent).not.toMatch(/no wheel for the target/)
  })

  const needingPython = () => {
    const needsPython = { ...ORJSON, noWheelFix: { version: "3.9.15", publishes: "requires-python" as const, requiresPython: ">=3.11.5", lowestPython: "3.11.5" } }
    const swap = (list: PipPackage[]) => list.map((p) => (p.name === "orjson" ? { ...p, cves: [needsPython] } : p))
    return { ...proposal, packages: swap(proposal.packages), proposed: { ...proposal.proposed!, packages: swap(proposal.proposed!.packages) } }
  }

  it("moves the target to the Python the fix needs, then analyses again", async () => {
    vi.mocked(setPipPython).mockResolvedValue({} as Project)
    vi.mocked(queueAnalysis).mockResolvedValue({ id: "20261211T100000Z" } as Analysis)
    renderReview({ ...needingPython(), without: [{ name: "redis", version: "9.9.9", registry: "pypi.org", direct: true }] })
    fireEvent.click(screen.getByRole("button", { name: "Decide orjson" }))
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Use Python 3.11.5 and analyse again" }))
    await waitFor(() => expect(router.navigate).toHaveBeenCalledWith({ to: "/crossings/$projectId", params: { projectId: "ledger-service" }, search: { analysis: "20261211T100000Z" } }))
    expect(setPipPython).toHaveBeenCalledWith("ledger-service", "3.11.2", "3.11.5")
    // Retrying the shown analysis keeps the dependencies it left out.
    expect(queueAnalysis).toHaveBeenCalledWith("ledger-service", ID)
    expect(vi.mocked(setPipPython).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(queueAnalysis).mock.invocationCallOrder[0])
  })

  it("sends the Python this Review shows as the current one when the project reads a newer one", async () => {
    vi.mocked(setPipPython).mockResolvedValue({} as Project)
    vi.mocked(queueAnalysis).mockResolvedValue({ id: "20261211T100000Z" } as Analysis)
    const analysis = analysisOf(needingPython())
    // Another change moved the project's target after this analysis ran on 3.11.2.
    const project = { ...projectOf(analysis), pipTarget: { ...target, python: "3.12.0" } } as Project
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={client}>
        <PipReviewScreen project={project} analysis={analysis} onNavigateStep={vi.fn()} />
      </QueryClientProvider>,
    )
    fireEvent.click(screen.getByRole("button", { name: "Decide orjson" }))
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Use Python 3.11.5 and analyse again" }))
    await waitFor(() => expect(setPipPython).toHaveBeenCalled())
    expect(setPipPython).toHaveBeenCalledWith("ledger-service", "3.11.2", "3.11.5")
  })

  it("shows the route's refusal in Decide and analyses nothing", async () => {
    const detail = "the target's Python changed since it was read: the target runs Python 3.12.0 now"
    vi.mocked(setPipPython).mockRejectedValue(new ProblemError(409, { type: "about:blank", title: "set python", status: 409, detail }))
    renderReview(needingPython())
    fireEvent.click(screen.getByRole("button", { name: "Decide orjson" }))
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Use Python 3.11.5 and analyse again" }))
    expect(await within(screen.getByRole("dialog")).findByText(detail)).toBeInTheDocument()
    expect(queueAnalysis).not.toHaveBeenCalled()
    expect(router.navigate).not.toHaveBeenCalled()
  })

  it("explains the wheel beside the head of CVEs with no fix for the target", () => {
    renderReview(proposal)
    const reasons = screen.getByRole("region", { name: "Reasons" })
    expect(within(reasons).getByRole("button", { name: "What a wheel is" })).toBeDefined()
  })

  it("keeps a pin's place on one line, its full text on hover", () => {
    renderReview(proposal)
    const place = within(screen.getByRole("row", { name: /^Django/ })).getByText("requirements.txt:2")
    expect(place).toHaveClass("truncate")
    expect(place).toHaveAttribute("title", "requirements.txt:2")
  })

  // jinja2 also offers 3.1.5, which fixes one of its two CVEs, and 3.1.0, which fixes none.
  const choosing = { ...proposal, pins: pins.map((p) => (p.name === "jinja2" ? { ...p, candidates: [...p.candidates, analysed("3.1.5", "2024-12-21", ["CVE-2024-56201"]), analysed("3.1.0", "2022-04-28", [])] } : p)) }
  const openVersions = (name: string) => {
    const toggle = screen.getByRole("button", { name: `Versions of ${name}` })
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "true")
    return screen.getByRole("radiogroup", { name: `Version of ${name}` })
  }
  const lastSelection = () => vi.mocked(checkReview).mock.calls.at(-1)?.[2].selection

  it("marks a different pick Your choice and moves the counts", async () => {
    renderReview(choosing)
    const versions = openVersions("Jinja2")
    expect(within(versions).getByRole("radio", { name: /^3\.1\.6\b/ })).toBeChecked()
    fireEvent.click(within(versions).getByRole("radio", { name: /^3\.1\.5\b/ }))
    const jinja2 = screen.getByRole("row", { name: /^Jinja2/ })
    expect(within(jinja2).getByText("Your choice")).toBeDefined()
    expect(within(jinja2).getByText("3.1.6")).toBeDefined()
    expect(within(screen.getByRole("radiogroup", { name: "Version of Jinja2" })).getByRole("radio", { name: /^3\.1\.5\b/ })).toBeChecked()
    expect((document.querySelector("[data-known-cves]") as HTMLElement).textContent).toMatch(/Known CVEs\s*7\s*to\s*3/)
    expect(screen.getByRole("button", { name: /^3 pins updated\s*4 known CVEs fixed$/ })).toBeDefined()
    expect(screen.queryByRole("dialog")).toBeNull()
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] }))
  })

  it("opens again on the choice its last export sealed", async () => {
    const sealed = { id: "20261205T144132Z", projectId: "ledger-service", analysisId: ID, state: "done", createdAt: "2026-12-05T14:41:32Z", requirements: { files: [{ name: "requirements.txt", sha256: "0", pins: [{ name: "Jinja2", line: 4, from: "3.0.3", to: "3.1.5", before: [], after: [] }, { name: "django", line: 2, from: "4.2.11", to: "4.2.16", before: [], after: [] }] }], unchanged: 1, inArchive: true, readAt: "2026-12-05T14:41:00Z" } } as Export
    renderReview(choosing, undefined, undefined, [sealed])
    const jinja2 = screen.getByRole("row", { name: /^Jinja2/ })
    expect(within(jinja2).getByText("Your choice")).toBeDefined()
    expect(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.1\.5\b/ })).toBeChecked()
    // certifi's proposal is not in the sealed files: the export kept its pinned version.
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2023.7.22"], django: ["4.2.16"], jinja2: ["3.1.5"] }))
  })

  const stopped = (selection: Record<string, string[]>) => ({ id: "20261205T150000Z", projectId: "ledger-service", analysisId: ID, state: "cancelled", createdAt: "2026-12-05T15:00:00Z", selection }) as Export

  it("opens again on the choice a cancelled export was asked for and seals it again", async () => {
    const set = { packages: proposedSet.map((p) => (p.name === "jinja2" ? { ...p, version: "3.1.5", cves: [finding("CVE-2025-27516", "MEDIUM", ["3.1.6"])] } : p)) }
    vi.mocked(getSelection).mockResolvedValue({ key: "k1", selection: { certifi: "2024.7.4", django: "4.2.16", jinja2: "3.1.5" }, state: "resolved", started: "2026-12-05T10:00:00Z", set })
    vi.mocked(queueExport).mockResolvedValue({ id: "20261205T151000Z", projectId: "ledger-service", analysisId: ID, state: "queued", createdAt: "2026-12-05T15:10:00Z" } as Export)
    renderReview(choosing, { "cve-without-fix:orjson": "No wheel for glibc 2.28; JSON input is our own" }, undefined, [stopped({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] })])
    expect(within(screen.getByRole("row", { name: /^Jinja2/ })).getByText("Your choice")).toBeDefined()
    expect(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.1\.5\b/ })).toBeChecked()
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(seal())
    await waitFor(() => expect(queueExport).toHaveBeenCalled())
    expect(vi.mocked(queueExport).mock.calls[0][2].selection).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] })
  })

  it("opens again on a chosen set the server kept with that set's wheels, advisories and size", async () => {
    // The server answers a kept set at once, with no running state to read it by its key.
    const set = {
      packages: proposedSet.map((p) => (p.name === "jinja2" ? { ...p, version: "3.1.5", wheel: { ...wheel("jinja2", "3.1.5"), size: 5000 }, cves: [finding("CVE-2025-27516", "MEDIUM", ["3.1.6"])] } : p)),
      advisories: { "CVE-2024-27454": { title: "orjson does not limit the recursion of deeply nested JSON" } },
    }
    vi.mocked(resolveSelection).mockResolvedValue({ key: "k1", selection: { certifi: "2024.7.4", django: "4.2.16", jinja2: "3.1.5" }, state: "resolved", started: "2026-12-05T10:00:00Z", ended: "2026-12-05T10:00:05Z", set })
    renderReview(choosing, ORJSON_REASON, undefined, [stopped({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] })])
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    expect(getSelection).not.toHaveBeenCalled()
    // Seven wheels of 1000 bytes and jinja2 3.1.5's of 5000; the proposal's eight weigh 7.8 KB.
    const wheels = screen.getByRole("region", { name: /^Wheels for/ })
    expect((wheels.querySelector("[data-total]") as HTMLElement).textContent).toMatch(/11\.7 KB/)
    expect(screen.getByRole("button", { name: /^3 pins updated\s*4 known CVEs fixed$/ })).toBeDefined()
    fireEvent.click(screen.getByRole("button", { name: "Change orjson" }))
    expect(within(screen.getByRole("dialog")).getByText("orjson does not limit the recursion of deeply nested JSON")).toBeDefined()
  })

  it("shows why the chosen set did not read and keeps Seal closed", async () => {
    vi.mocked(resolveSelection).mockRejectedValue(new ProblemError(404, { type: "about:blank", title: "resolve selection", status: 404, detail: "the chosen set is not on disk" }))
    renderReview(choosing, ORJSON_REASON, undefined, [stopped({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] })])
    expect(await screen.findByText("The set with your choices was not checked: the chosen set is not on disk")).toBeDefined()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
  })

  it("takes the choice of a cancelled export whose record arrives after Review opened on it queued", async () => {
    const asked = stopped({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] })
    const { exportsRead } = renderReview(choosing, undefined, undefined, [{ ...asked, state: "queued", selection: undefined }])
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.6"] }))
    exportsRead([asked])
    expect(within(screen.getByRole("row", { name: /^Jinja2/ })).getByText("Your choice")).toBeDefined()
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] }))
  })

  it("keeps a choice made while an export was queued over the one its cancelled record arrives with", async () => {
    // Review stays open in another tab while the seal waits; that tab picks Jinja2 3.1.5, then the seal is cancelled.
    const asked = stopped({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.6"] })
    const { exportsRead } = renderReview(choosing, undefined, undefined, [{ ...asked, state: "queued", selection: undefined }])
    fireEvent.click(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.1\.5\b/ }))
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] }))
    exportsRead([asked])
    expect(within(screen.getByRole("row", { name: /^Jinja2/ })).getByText("Your choice")).toBeDefined()
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] }))
  })

  it("keeps the choice of a later stopped export when an earlier one reads as the latest again", async () => {
    // The later seal is removed or skipped as unreadable, so the earlier record is the latest the project lists.
    const earlier = stopped({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.6"] })
    const later = { ...stopped({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] }), id: "20261205T151000Z", state: "failed", createdAt: "2026-12-05T15:10:00Z" } as Export
    const { exportsRead } = renderReview(choosing, undefined, undefined, [earlier])
    exportsRead([earlier, later])
    expect(within(screen.getByRole("row", { name: /^Jinja2/ })).getByText("Your choice")).toBeDefined()
    exportsRead([earlier])
    expect(within(screen.getByRole("row", { name: /^Jinja2/ })).getByText("Your choice")).toBeDefined()
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] }))
  })

  it("opens on the proposal a cancelled export asked for, over the choice an earlier archive sealed", async () => {
    const sealed = { id: "20261205T144132Z", projectId: "ledger-service", analysisId: ID, state: "done", createdAt: "2026-12-05T14:41:32Z", requirements: { files: [{ name: "requirements.txt", sha256: "0", pins: [{ name: "Jinja2", line: 4, from: "3.0.3", to: "3.1.5", before: [], after: [] }] }], unchanged: 1, inArchive: true, readAt: "2026-12-05T14:41:00Z" } } as Export
    renderReview(choosing, undefined, undefined, [sealed, stopped({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.6"] })])
    expect(within(screen.getByRole("row", { name: /^Jinja2/ })).queryByText("Your choice")).toBeNull()
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.6"] }))
    expect(resolveSelection).not.toHaveBeenCalled()
  })

  it("opens again on the pins as written after an export that moved none", async () => {
    const fetched = vi.fn(async () => new Response(JSON.stringify({ title: "not found" }), { status: 404 }))
    vi.stubGlobal("fetch", fetched)
    const sealed = { id: "20261205T144132Z", projectId: "ledger-service", analysisId: ID, state: "done", createdAt: "2026-12-05T14:41:32Z" } as Export
    renderReview(choosing, undefined, undefined, [sealed])
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2023.7.22"], django: ["4.2.11"], jinja2: ["3.0.3"] }))
    expect(fetched).toHaveBeenCalledWith("/api/projects/ledger-service/exports/20261205T144132Z/requirements.zip", undefined)
    expect(screen.queryByText(/did not read/)).toBeNull()
    vi.unstubAllGlobals()
  })

  it("opens on the proposal a cancelled export asked for, after an export that moved no pin", async () => {
    const fetched = vi.fn(async () => new Response(JSON.stringify({ title: "not found" }), { status: 404 }))
    vi.stubGlobal("fetch", fetched)
    const sealed = { id: "20261205T144132Z", projectId: "ledger-service", analysisId: ID, state: "done", createdAt: "2026-12-05T14:41:32Z" } as Export
    renderReview(choosing, undefined, undefined, [sealed, stopped({})])
    await waitFor(() => expect(fetched).toHaveBeenCalled())
    await new Promise((settle) => setTimeout(settle, 50))
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.6"] }))
    vi.unstubAllGlobals()
  })

  it("takes the choice of a cancelled export whose record arrives after Review opened on the pins an export moving none left", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ title: "not found" }), { status: 404 })))
    const sealed = { id: "20261205T144132Z", projectId: "ledger-service", analysisId: ID, state: "done", createdAt: "2026-12-05T14:41:32Z" } as Export
    const asked = stopped({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] })
    const { exportsRead } = renderReview(choosing, undefined, undefined, [sealed, { ...asked, state: "queued", selection: undefined }])
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2023.7.22"], django: ["4.2.11"], jinja2: ["3.0.3"] }))
    exportsRead([sealed, asked])
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.5"] }))
    vi.unstubAllGlobals()
  })

  it("says the sealed choice did not read and never shows the proposal as sealed", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ title: "requirements index damaged" }), { status: 500 })))
    const sealed = { id: "20261205T144132Z", projectId: "ledger-service", analysisId: ID, state: "done", createdAt: "2026-12-05T14:41:32Z" } as Export
    renderReview(choosing, undefined, undefined, [sealed])
    expect(await screen.findByText("The choice the last archive sealed did not read: requirements index damaged. Review shows the proposal.")).toBeDefined()
    expect(within(screen.getByRole("row", { name: /^Jinja2/ })).queryByText("Your choice")).toBeNull()
    vi.unstubAllGlobals()
  })

  it("keeps Seal closed while it reads what the last archive sealed", async () => {
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => {})))
    const sealed = { id: "20261205T144132Z", projectId: "ledger-service", analysisId: ID, state: "done", createdAt: "2026-12-05T14:41:32Z" } as Export
    renderReview(choosing, undefined, undefined, [sealed])
    // The step bar also names a Seal step once an archive is sealed; the page's Seal comes last.
    expect(screen.getAllByRole("button", { name: /^Seal/ }).at(-1)).toHaveAttribute("aria-disabled", "true")
    expect(screen.getByText("Reading what the last archive sealed")).toBeDefined()
    vi.unstubAllGlobals()
  })

  it("says what the Current row and the newer versions count", () => {
    renderReview(choosing)
    const versions = openVersions("Jinja2")
    const note = versions.parentElement?.querySelector("[data-counted]") as HTMLElement
    expect(note.textContent).toBe("Current counts the CVEs of the pinned package alone. A newer version counts those of every package it resolves with.")
  })

  it("keeps a picked pin in its place among the updated ones", () => {
    renderReview(choosing)
    const order = () => screen.getAllByRole("button", { name: /^Versions of / }).map((b) => b.getAttribute("aria-label"))
    const before = order()
    fireEvent.click(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.1\.0\b/ }))
    // Fixing nothing now, jinja2 would sort after certifi; the row stays under the pointer instead.
    expect(order()).toEqual(before)
  })

  it("keeps what fixes the rest of a picked pin on one line", () => {
    renderReview(choosing)
    const versions = openVersions("Jinja2")
    fireEvent.click(within(versions).getByRole("radio", { name: /^3\.1\.5\b/ }))
    const jinja2 = screen.getByRole("row", { name: /^Jinja2/ })
    const fixed = within(jinja2).getByText("3.1.6").parentElement as HTMLElement
    expect(fixed.className).toMatch(/\bwhitespace-nowrap\b/)
  })

  it("keeps the pin as written when the pinned version is chosen", async () => {
    renderReview(choosing)
    fireEvent.click(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.0\.3\b/ }))
    expect(screen.queryByText("Your choice")).toBeNull()
    expect(screen.getByRole("button", { name: /^2 pins updated/ })).toBeDefined()
    expect((document.querySelector("[data-known-cves]") as HTMLElement).textContent).toMatch(/Known CVEs\s*7\s*to\s*4/)
    // The pin stays open where it went, so the developer can take the proposal back.
    expect(within(screen.getByRole("radiogroup", { name: "Version of Jinja2" })).getByRole("radio", { name: /^3\.0\.3\b/ })).toBeChecked()
    // Named at its pinned version, since a pin the selection leaves out moves as the proposal does.
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.0.3"] }))
  })

  it("clears Your choice when the proposal is picked again and keeps the proposal's order", async () => {
    renderReview(choosing)
    const order = () => screen.getAllByRole("button", { name: /^Versions of / }).map((b) => b.getAttribute("aria-label"))
    const before = order()
    fireEvent.click(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.1\.0\b/ }))
    expect(screen.getByText("Your choice")).toBeDefined()
    fireEvent.click(within(screen.getByRole("radiogroup", { name: "Version of Jinja2" })).getByRole("radio", { name: /^3\.1\.6\b/ }))
    expect(screen.queryByText("Your choice")).toBeNull()
    expect(order()).toEqual(before)
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.6"] }))
    expect(resolveSelection).not.toHaveBeenCalled()
  })

  it("gives the current version its release age", () => {
    const aged = { ...choosing, packages: choosing.packages.map((p) => (p.name === "jinja2" ? { ...p, wheel: { ...wheel("jinja2", "3.0.3"), uploadedAt: "2021-11-09T15:00:00Z" } } : p)) }
    renderReview(aged)
    expect(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.0\.3, .*, 5 years, Current$/ })).toBeDefined()
  })

  const ORJSON_REASON = { "cve-without-fix:orjson": "No wheel for glibc 2.28; JSON input is our own" }
  const kept = (state: string, more: object = {}) => ({ key: "k1", selection: { certifi: "2024.7.4", django: "4.2.16", jinja2: "3.1.5" }, state, started: "2026-12-05T10:00:00Z", ...more })

  it("says Checking the set with your choices and keeps Seal disabled until resolved", async () => {
    const set = { packages: proposedSet.map((p) => (p.name === "jinja2" ? { ...p, version: "3.1.5", cves: [finding("CVE-2025-27516", "MEDIUM", ["3.1.6"])] } : p)) }
    vi.mocked(getSelection).mockResolvedValue(kept("resolved", { set }))
    renderReview(choosing, ORJSON_REASON)
    fireEvent.click(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.1\.5\b/ }))
    const cause = screen.getByText("Checking the set with your choices")
    expect(cause.closest("[aria-live=polite]")).not.toBeNull()
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    await waitFor(() => expect(resolveSelection).toHaveBeenCalledWith("ledger-service", ID, { certifi: "2024.7.4", django: "4.2.16", jinja2: "3.1.5" }))
    await waitFor(() => expect(seal()).not.toHaveAttribute("aria-disabled"))
    expect(screen.queryByText("Checking the set with your choices")).toBeNull()
    expect(screen.getByText("Your choice")).toBeDefined()
  })

  it("shows uv's cause and marks the pins it names", async () => {
    const uv = "Because jinja2==3.1.5 depends on markupsafe>=2.0 and you require markupsafe==1.1.1, we can conclude that your requirements are unsatisfiable."
    vi.mocked(resolveSelection).mockResolvedValue(kept("failed", { cause: uv, pins: ["jinja2"], ended: "2026-12-05T10:00:05Z" }))
    renderReview(choosing, ORJSON_REASON)
    fireEvent.click(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.1\.5\b/ }))
    await waitFor(() => expect(screen.getByText((text) => text.includes(`does not resolve: ${uv}`))).toBeDefined())
    expect(seal()).toHaveAttribute("aria-disabled", "true")
    const jinja2 = screen.getByRole("row", { name: /^Jinja2/ })
    expect(within(jinja2).getByText("Does not resolve")).toBeDefined()
    expect(within(jinja2).getByText("Your choice")).toBeDefined()
    expect(within(screen.getByRole("row", { name: /^Django/ })).queryByText("Does not resolve")).toBeNull()
  })

  const pulling = {
    ...proposal,
    packages: [...written, pkg("asgiref", "3.8.1", { files: [] }), pkg("sqlparse", "0.5.0", { files: [] })],
    proposed: { packages: [...proposedSet, pkg("asgiref", "3.8.1", { files: [], via: ["django"] }), pkg("sqlparse", "0.5.3", { files: [], via: ["django"] })] },
  }

  it("lists pulled-in packages changed first with via", () => {
    renderReview(pulling)
    const toggle = screen.getByRole("button", { name: /^3 packages pulled in/ })
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "true")
    const list = screen.getByRole("table", { name: "Packages pulled in" })
    const rows = within(list).getAllByRole("row").slice(1)
    expect(rows.map((row) => row.querySelector("[data-pulled-name]")?.textContent)).toEqual(["charset-normalizer", "sqlparse", "asgiref"])
    expect(rows[0].textContent).toMatch(/2\.0\.12\s*to\s*3\.4\.2/)
    expect(within(rows[0]).getByText("via requests")).toBeDefined()
    expect(within(rows[2]).getByText("via django")).toBeDefined()
    expect(within(rows[2]).getByText("3.8.1")).toBeDefined()
  })

  it("asks no reason for a pulled-in package across its major", async () => {
    renderReview(pulling, ORJSON_REASON)
    await waitFor(() => expect(checkReview).toHaveBeenCalled())
    expect(within(screen.getByRole("region", { name: "Reasons" })).queryByText("charset-normalizer")).toBeNull()
    expect(vi.mocked(checkReview).mock.calls.at(-1)?.[2].reasons?.map((r) => r.dependencies[0])).toEqual(["orjson"])
  })

  it("opens Jump from a version outside the major and sends its reason", async () => {
    vi.mocked(checkReview).mockResolvedValue(checked({ ready: false, needs: [{ kind: "major-jump", dependencies: ["urllib3"], version: "2.5.0", from: "1.26.20", covered: false }] }))
    renderReview(proposal, ORJSON_REASON)
    fireEvent.click(screen.getByRole("button", { name: /^1 pin kept on its major/ }))
    openVersions("urllib3")
    fireEvent.click(screen.getByRole("button", { name: "Jump urllib3 to 2.5.0" }))
    const dialog = screen.getByRole("dialog")
    expect(within(dialog).getByRole("radio", { name: "Jump to 2.5.0" })).toHaveAttribute("aria-checked", "true")
    fireEvent.change(within(dialog).getByLabelText(/^Reason/), { target: { value: "urllib3 2 runs in our client tests since PR #301" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Record" }))
    expect(screen.queryByRole("dialog")).toBeNull()
    await waitFor(() => expect(lastSelection()).toEqual({ certifi: ["2024.7.4"], django: ["4.2.16"], jinja2: ["3.1.6"], urllib3: ["2.5.0"] }))
    await waitFor(() => expect(vi.mocked(checkReview).mock.calls.at(-1)?.[2].reasons).toContainEqual({ kind: "major-jump", dependencies: ["urllib3"], text: "urllib3 2 runs in our client tests since PR #301" }))
  })

  it("leaves room for a version change of two calendar versions on one line", () => {
    renderReview(proposal)
    const header = screen.getAllByRole("columnheader", { name: "Version" })[0]
    expect(header.className).toMatch(/min-w-/)
  })

  it("lists ten packages pulled in, then Show all", () => {
    const more = Array.from({ length: 11 }, (_, i) => pkg(`pulled-${String(i).padStart(2, "0")}`, "1.0.0", { files: [], via: ["django"] }))
    renderReview({ ...proposal, proposed: { packages: [...proposedSet, ...more] } })
    fireEvent.click(screen.getByRole("button", { name: /^12 packages pulled in/ }))
    const rows = () => within(screen.getByRole("table", { name: "Packages pulled in" })).getAllByRole("row").slice(1)
    expect(rows()).toHaveLength(10)
    fireEvent.click(screen.getByRole("button", { name: "Show all 12 packages" }))
    expect(rows()).toHaveLength(12)
    expect(screen.queryByRole("button", { name: "Show all 12 packages" })).toBeNull()
  })

  it("sends no check while the set with your choices resolves", async () => {
    vi.mocked(getSelection).mockResolvedValue(kept("running"))
    renderReview(choosing, ORJSON_REASON)
    await waitFor(() => expect(checkReview).toHaveBeenCalled())
    fireEvent.click(within(openVersions("Jinja2")).getByRole("radio", { name: /^3\.1\.5\b/ }))
    await waitFor(() => expect(getSelection).toHaveBeenCalled())
    await act(() => new Promise((resolve) => setTimeout(resolve, 600)))
    expect(screen.getByText("Checking the set with your choices")).toBeDefined()
    expect(vi.mocked(checkReview).mock.calls.map((call) => call[2].selection?.jinja2)).not.toContainEqual(["3.1.5"])
  })

  it("asks no reason the check names for a package the set no longer ships", async () => {
    vi.mocked(checkReview).mockResolvedValue(checked({ ready: false, needs: [{ kind: "cve-without-fix", dependencies: ["markupsafe"], version: "1.1.1", covered: false }] }))
    renderReview(proposal, ORJSON_REASON)
    await waitFor(() => expect(checkReview).toHaveBeenCalled())
    await act(() => new Promise((resolve) => setTimeout(resolve, 50)))
    expect(within(screen.getByRole("region", { name: "Reasons" })).queryByText("markupsafe")).toBeNull()
    expect(screen.queryByText(/markupsafe/)).toBeNull()
  })

  it("shows each group's count with 0", () => {
    renderReview(proposal)
    expect(screen.getByRole("button", { name: /^3 pins updated\s*5 known CVEs fixed$/ })).toBeDefined()
    expect(screen.getByRole("button", { name: /^1 pin kept on its major\s*1 high\s*left$/ })).toBeDefined()
    expect(screen.getByRole("button", { name: /^2 pins unchanged\s*0 known CVEs$/ })).toBeDefined()
    expect(document.querySelector("[data-group=pulled-in]")?.textContent).toMatch(/^1 package pulled in\s*1 changed · 0 known CVEs$/)
  })
})
