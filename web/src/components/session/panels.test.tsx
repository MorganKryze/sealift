import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { checkReview, getProjectManifest, queueAnalysis, type Analysis, type Candidate, type DependencyResult, type Project } from "@/api/projects"
import { DecidePanel, JumpPanel, PipDecidePanel, PipJumpPanel, SignalDecidePanel } from "@/components/session/review-panels"
import type { Signalled } from "@/components/session/signals-band"
import type { PipPackage } from "@/lib/pipReview"
import { ReviewScreen } from "@/components/session/review-screen"

const navigate = vi.hoisted(() => vi.fn())

vi.mock("@/api/projects", async () => {
  const actual = await vi.importActual<typeof import("@/api/projects")>("@/api/projects")
  return { ...actual, queueExport: vi.fn(), getProjectManifest: vi.fn(), checkReview: vi.fn(), queueAnalysis: vi.fn() }
})
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { children: ReactNode }) => <a href="/">{children}</a>,
  useNavigate: () => navigate,
}))

function candidate(version: string, overrides: Partial<Candidate> = {}): Candidate {
  return { version, vector: [0, 0, 0, 0, 0], cves: [], signals: [], key: true, resolved: true, leavesLine: false, published: "2025-03-31T14:00:00Z", ...overrides }
}

const noFix = (id: string, severity: string, pkg: string) => ({ id, severity, package: pkg, fixedIn: "" })

const htmlMinifier: DependencyResult = {
  name: "html-minifier", current: "4.0.0", vector: [0, 1, 0, 0, 0], candidates: [],
  cves: [noFix("CVE-2022-37620", "HIGH", "html-minifier@4.0.0")],
}
const lodashTemplate: DependencyResult = {
  name: "lodash.template", current: "4.5.0", best: "4.6.0", vector: [0, 0, 1, 0, 0],
  cves: [{ id: "CVE-2019-10744", severity: "MEDIUM", package: "lodash.template@4.5.0", fixedIn: "4.5.1" }],
  candidates: [candidate("4.6.0", { vector: [0, 1, 0, 0, 0], cves: [noFix("CVE-2021-23337", "HIGH", "lodash.template@4.6.0")] })],
}
const family = (name: string, current: string, jump: string): DependencyResult => ({
  name, current, jump, family: "react 19", vector: [0, 0, 0, 0, 0], cves: [],
  candidates: [candidate(jump, { leavesLine: true })],
})
const esbuild: DependencyResult = {
  name: "esbuild", current: "0.21.5", jump: "0.25.12", vector: [0, 0, 1, 0, 0],
  cves: [{ id: "GHSA-67mh-4wv8-2f99", severity: "MEDIUM", package: "esbuild@0.21.5", fixedIn: "0.25.0" }],
  candidates: [candidate("0.25.12", { leavesLine: true, published: "2025-11-01T12:00:00Z" })],
}
const dependencies = [htmlMinifier, lodashTemplate, family("react", "18.3.1", "19.2.0"), family("react-dom", "18.3.1", "19.2.0"), family("@types/react", "18.3.12", "19.2.2"), esbuild]

const analysis = {
  id: "20261124T101500Z", projectId: "demo", state: "done", createdAt: "2026-11-24T10:15:00Z",
  result: {
    target: { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "12.3.4" },
    before: [0, 1, 2, 0, 0], dependencies, warnings: [],
    families: [{ name: "react 19", members: ["@types/react", "react", "react-dom"] }],
  },
} as Analysis
const project = {
  id: "demo", name: "web-portal", target: analysis.result!.target, createdAt: "2026-11-24T10:14:00Z", analyses: [analysis], exports: [],
} as unknown as Project

const stored = (key: "selection" | "reasons") => JSON.parse(sessionStorage.getItem(`sealift:${key}:${analysis.id}`) ?? "{}")

function renderReview() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })}>
      <ReviewScreen project={project} analysis={analysis} onNavigateStep={() => {}} />
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  sessionStorage.clear()
  navigate.mockReset()
  vi.mocked(checkReview).mockReset().mockRejectedValue(new Error("offline"))
  vi.mocked(queueAnalysis).mockReset()
  vi.mocked(getProjectManifest).mockReset().mockResolvedValue(
    JSON.stringify({ name: "web-portal", dependencies: { "lodash.template": "4.5.0", react: "18.3.1", "react-dom": "18.3.1", esbuild: "0.21.5" }, devDependencies: { "html-minifier": "4.0.0", "@types/react": "18.3.12" } }),
  )
})

const panel = () => screen.getByRole("dialog")
const rowOf = (name: string) => screen.getByText(name, { selector: "[data-reason-name]" }).closest("[data-reason-row]") as HTMLElement

describe("DecidePanel", () => {
  const angular: DependencyResult = {
    name: "angular", current: "1.8.3", vector: [0, 1, 1, 0, 0], candidates: [],
    cves: [noFix("CVE-2024-21490", "HIGH", "angular@1.8.3"), { id: "CVE-2025-4690", severity: "MEDIUM", package: "angular@1.8.3" }],
  }

  it("opens Decide with its CVEs and no fixed version", () => {
    render(<DecidePanel dependency={angular} dev reason="" onRecord={() => {}} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByRole("heading", { name: "Decision" })).toBeInTheDocument()
    expect(within(dialog).getByText("angular")).toBeInTheDocument()
    expect(within(dialog).getAllByText("1.8.3").length).toBeGreaterThan(0)
    expect(within(dialog).getByText("CVE-2024-21490")).toBeInTheDocument()
    expect(within(dialog).getByText("CVE-2025-4690")).toBeInTheDocument()
    expect(within(dialog).getByText("No fixed version")).toBeInTheDocument()
    expect(within(dialog).getByText("fix not recorded")).toBeInTheDocument()
    expect(within(dialog).getByText("Dev dependency")).toBeInTheDocument()
    const newest = within(dialog).getByText("Newest version").nextElementSibling as HTMLElement
    expect(newest).toHaveTextContent("1.8.3, this one")
    expect(within(newest).getByText("1.8.3")).toHaveClass("font-mono")
    expect(within(newest).getByText(", this one", { exact: false, selector: "span:not(.font-mono)" })).toBeInTheDocument()
    expect(within(dialog).getByRole("radio", { name: "Carry" })).toHaveAttribute("aria-checked", "true")
  })

  it("keeps Record disabled with its cause until a reason is written", () => {
    const onRecord = vi.fn()
    render(<DecidePanel dependency={angular} dev={false} reason="" onRecord={onRecord} onClose={() => {}} />)
    const record = screen.getByRole("button", { name: "Record" })
    expect(record).toHaveAttribute("aria-disabled", "true")
    expect(record).toHaveAccessibleDescription("Write a reason to record.")
    fireEvent.click(record)
    expect(onRecord).not.toHaveBeenCalled()
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: "first line\nsecond line" } })
    expect(record).toHaveAccessibleDescription("Keep the reason on one line, with no tab or control character.")
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: "  Templates are our own files  " } })
    expect(record).not.toHaveAttribute("aria-disabled")
    fireEvent.click(record)
    expect(onRecord).toHaveBeenCalledWith({ carry: true, reason: "Templates are our own files" })
  })

  it("links a CVE id to its advisory only when it matches", () => {
    const ids = ["CVE-2022-37620", "GHSA-2fx7-6rpj-5w4c", 'CVE-2022-37620"><x', "GHSA-0000-0000-0000", "PYSEC-2024-1"]
    const odd: DependencyResult = { ...angular, cves: ids.map((id) => noFix(id, "HIGH", "odd@1.0.0")) }
    render(<DecidePanel dependency={odd} dev={false} reason="" onRecord={() => {}} onClose={() => {}} />)
    const nvd = screen.getByRole("link", { name: "CVE-2022-37620" })
    expect(nvd).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2022-37620")
    const ghsa = screen.getByRole("link", { name: "GHSA-2fx7-6rpj-5w4c" })
    expect(ghsa).toHaveAttribute("href", "https://github.com/advisories/GHSA-2fx7-6rpj-5w4c")
    for (const link of [nvd, ghsa]) {
      expect(link).toHaveAttribute("target", "_blank")
      expect(link.getAttribute("rel")?.split(" ").sort()).toEqual(["noopener", "noreferrer"])
    }
    for (const id of ids.slice(2)) {
      expect(screen.getByText(id).closest("a")).toBeNull()
    }
    expect(screen.getAllByRole("link").filter((a) => a.textContent !== "Read more")).toHaveLength(2)
  })

  it("explains CVE in Decide and major jump in Jump", () => {
    const { unmount } = render(<DecidePanel dependency={angular} dev={false} reason="" onRecord={() => {}} onClose={() => {}} />)
    expect(within(panel()).getAllByRole("button", { name: "What a CVE is" })).toHaveLength(1)
    expect(within(panel()).queryByRole("button", { name: "What a major jump is" })).toBeNull()
    unmount()
    render(<JumpPanel dependency={esbuild} reason="" onRecord={() => {}} onClose={() => {}} />)
    expect(within(panel()).getAllByRole("button", { name: "What a major jump is" })).toHaveLength(1)
    const change = within(panel()).getByText("0.21.5").closest("[data-version-change]") as HTMLElement
    expect(within(change).getByRole("button", { name: "What a major jump is" })).toBeInTheDocument()
  })
})

describe("the panels on the review", () => {
  it("records a carried reason into its row", async () => {
    renderReview()
    fireEvent.click(within(rowOf("html-minifier")).getByRole("button", { name: "Decide html-minifier" }))
    await waitFor(() => expect(within(panel()).getByText("Dev dependency")).toBeInTheDocument())
    fireEvent.change(within(panel()).getByLabelText(/^Reason/), { target: { value: "Dev dependency, runs at build time on our own HTML" } })
    fireEvent.click(within(panel()).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull())
    expect(within(rowOf("html-minifier")).getByText("“Dev dependency, runs at build time on our own HTML”")).toBeInTheDocument()
    expect(stored("reasons")).toEqual({ "cve-without-fix:html-minifier": "Dev dependency, runs at build time on our own HTML" })
  })

  it("leaves a package out with no reason", async () => {
    renderReview()
    fireEvent.click(within(rowOf("lodash.template")).getByRole("button", { name: "Decide lodash.template" }))
    fireEvent.click(within(panel()).getByRole("radio", { name: "Leave out" }))
    expect(within(panel()).queryByLabelText(/^Reason/)).toBeNull()
    expect(within(panel()).getByText(/The archive will not carry lodash\.template/)).toBeInTheDocument()
    const record = within(panel()).getByRole("button", { name: "Record" })
    expect(record).not.toHaveAttribute("aria-disabled")
    fireEvent.click(record)
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull())
    expect(stored("selection")["lodash.template"]).toEqual([])
    expect(stored("reasons")).toEqual({})
    expect(screen.queryByText("lodash.template", { selector: "[data-reason-name]" })).toBeNull()
  })

  it("jumps a family together", async () => {
    renderReview()
    fireEvent.click(screen.getByRole("button", { name: /packages kept on their major/ }))
    fireEvent.click(screen.getByRole("button", { name: "Jump react-dom" }))
    const dialog = panel()
    expect(within(dialog).getByRole("heading", { name: "Major jump" })).toBeInTheDocument()
    expect(within(dialog).getByText("3 packages that move together")).toBeInTheDocument()
    for (const name of ["react", "react-dom", "@types/react"]) expect(within(dialog).getByText(name, { selector: "td *, td" })).toBeInTheDocument()
    fireEvent.change(within(dialog).getByLabelText(/^Reason/), { target: { value: "Moved to React 19 in branch react-19, all tests green" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull())
    expect(stored("selection")).toMatchObject({ react: ["19.2.0"], "react-dom": ["19.2.0"], "@types/react": ["19.2.2"] })
    expect(stored("reasons")).toEqual({ "major-jump:react 19": "Moved to React 19 in branch react-19, all tests green" })
    expect(within(rowOf("react 19")).getByText("“Moved to React 19 in branch react-19, all tests green”")).toBeInTheDocument()
  })

  it("changes nothing on Escape", async () => {
    renderReview()
    fireEvent.click(screen.getByRole("button", { name: /packages kept on their major/ }))
    const before = sessionStorage.getItem(`sealift:selection:${analysis.id}`)
    fireEvent.click(screen.getByRole("button", { name: "Jump esbuild" }))
    fireEvent.change(within(panel()).getByLabelText(/^Reason/), { target: { value: "CI runs the new esbuild" } })
    fireEvent.keyDown(within(panel()).getByLabelText(/^Reason/), { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull())
    expect(sessionStorage.getItem(`sealift:selection:${analysis.id}`)).toBe(before)
    expect(stored("reasons")).toEqual({})
    expect(screen.getByRole("button", { name: "Jump esbuild" })).toBeInTheDocument()
  })

  it("gives the focus back to the row", async () => {
    renderReview()
    const decide = within(rowOf("html-minifier")).getByRole("button", { name: "Decide html-minifier" })
    decide.focus()
    fireEvent.click(decide)
    expect(panel()).toBeInTheDocument()
    fireEvent.keyDown(within(panel()).getByLabelText(/^Reason/), { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull())
    await waitFor(() => expect(decide).toHaveFocus())
  })
})

describe("the advisory row in Decide", () => {
  const minifier: DependencyResult = {
    name: "html-minifier", current: "4.0.0", vector: [0, 1, 0, 0, 0], candidates: [],
    cves: [noFix("CVE-2022-37620", "HIGH", "html-minifier@4.0.0")],
  }

  it("says what the flaw does with its date when the analysis carries it", () => {
    const advisories = { "CVE-2022-37620": { title: "html-minifier: ReDoS in the candidate parser", published: "2022-10-31T07:15:00Z" } }
    render(<DecidePanel dependency={minifier} dev={false} reason="" advisories={advisories} onRecord={() => {}} onClose={() => {}} />)
    const flaw = within(panel()).getByText("What the flaw does").parentElement as HTMLElement
    expect(within(flaw).getByText("html-minifier: ReDoS in the candidate parser")).toBeInTheDocument()
    expect(within(flaw).getByText("31 Oct 2022")).toBeInTheDocument()
  })

  it("leaves the row out when the analysis carries none", () => {
    render(<DecidePanel dependency={minifier} dev={false} reason="" onRecord={() => {}} onClose={() => {}} />)
    expect(within(panel()).queryByText("What the flaw does")).toBeNull()
  })
})

describe("the pip panels", () => {
  const wheel = (name: string, version: string) => ({ file: `${name}-${version}-py3-none-any.whl`, url: `https://files.example/${name}`, sha256: "a".repeat(64), size: 1000 })
  const requests: PipPackage = {
    name: "requests", version: "2.32.0", files: ["requirements.txt"], pinnedAt: [{ file: "requirements.txt", line: 6 }],
    wheel: wheel("requests", "2.32.0"), cves: [], yanked: { reason: "Yanked due to conflicts with CVE-2024-35195 mitigation" },
  }
  const ecdsa: PipPackage = {
    name: "ecdsa", version: "0.19.1", files: [], wheel: wheel("ecdsa", "0.19.1"),
    cves: [{ id: "CVE-2024-23342", severity: "HIGH", fixedVersions: [] }, { id: "CVE-2024-0001", severity: "LOW", fixedVersions: ["0.20.0"] }],
  }
  const django: PipPackage = {
    name: "django", version: "5.1.4", files: ["requirements.txt"], pinnedAt: [{ file: "requirements.txt", line: 3 }],
    wheel: { ...wheel("django", "5.1.4"), uploadedAt: "2025-03-31T14:00:00Z" }, cves: [],
    previous: { version: "4.2.16", cves: [{ id: "CVE-2024-45230", severity: "HIGH", fixedVersions: ["4.2.17"] }, { id: "CVE-2024-45231", severity: "MEDIUM", fixedVersions: ["4.2.17"] }], majorJump: true },
  }

  it("decides a yanked release with the index's reason, where it is pinned and its wheel", () => {
    const onReplace = vi.fn()
    render(<PipDecidePanel pkg={requests} kind="yanked" reason="" onRecord={() => {}} onReplace={onReplace} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByRole("heading", { name: "Decision" })).toBeInTheDocument()
    expect(within(dialog).getByText("Yanked")).toBeInTheDocument()
    expect(within(dialog).getByText("“Yanked due to conflicts with CVE-2024-35195 mitigation”")).toBeInTheDocument()
    expect(within(dialog).getByText("requirements.txt, line 6")).toBeInTheDocument()
    expect(within(dialog).getByText("requests-2.32.0-py3-none-any.whl")).toBeInTheDocument()
    expect(within(dialog).getByLabelText(/^Reason/)).toBeInTheDocument()
    fireEvent.click(within(dialog).getByRole("button", { name: "Replace files" }))
    expect(onReplace).toHaveBeenCalled()
  })

  it("says No reason given when the index gives none", () => {
    render(<PipDecidePanel pkg={{ ...requests, yanked: { reason: "" } }} kind="yanked" reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} />)
    expect(within(panel()).getByText("No reason given")).toBeInTheDocument()
  })

  it("shows the index's reason as text", () => {
    const markup = '<img src=x onerror="alert(1)"><b>bold</b>'
    render(<PipDecidePanel pkg={{ ...requests, yanked: { reason: markup } }} kind="yanked" reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} />)
    expect(within(panel()).getByText(`“${markup}”`)).toBeInTheDocument()
    expect(panel().querySelector("img, b")).toBeNull()
  })

  it("decides a CVE with no fix with its advisory, and a dependency pinned by no file", () => {
    const advisories = { "CVE-2024-23342": { title: "ecdsa: Minerva timing attack on P-256", published: "2024-01-23T00:15:00Z" } }
    render(<PipDecidePanel pkg={ecdsa} kind="cve-without-fix" advisories={advisories} reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByRole("link", { name: "CVE-2024-23342" })).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2024-23342")
    expect(within(dialog).getByText("No fixed version")).toBeInTheDocument()
    expect(within(dialog).queryByText("CVE-2024-0001")).toBeNull()
    expect(within(dialog).getByText("ecdsa: Minerva timing attack on P-256")).toBeInTheDocument()
    expect(within(dialog).getByText("23 Jan 2024")).toBeInTheDocument()
    expect(within(dialog).getByText("dependency")).toBeInTheDocument()
  })

  it("leaves the flaw out of a pip Decide when the analysis carries none", () => {
    render(<PipDecidePanel pkg={ecdsa} kind="cve-without-fix" reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} />)
    expect(within(panel()).queryByText("What the flaw does")).toBeNull()
  })

  it("offers no Carry or Leave out for pip", () => {
    const onRecord = vi.fn()
    render(<PipDecidePanel pkg={requests} kind="yanked" reason="" onRecord={onRecord} onReplace={() => {}} onClose={() => {}} />)
    expect(screen.queryByRole("radio")).toBeNull()
    expect(screen.queryByText("Carry")).toBeNull()
    expect(screen.queryByText("Leave out")).toBeNull()
    const record = screen.getByRole("button", { name: "Record" })
    expect(record).toHaveAttribute("aria-disabled", "true")
    expect(record).toHaveAccessibleDescription("Write a reason to record.")
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: "  Client tests pin 2.32.0 " } })
    fireEvent.click(record)
    expect(onRecord).toHaveBeenCalledWith("Client tests pin 2.32.0")
  })

  it("jumps with its facts and no Keep or Jump choice", () => {
    const onRecord = vi.fn()
    const onReplace = vi.fn()
    render(<PipJumpPanel pkg={django} reason="" onRecord={onRecord} onReplace={onReplace} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByRole("heading", { name: "Major jump" })).toBeInTheDocument()
    const change = within(dialog).getByText("4.2.16").closest("[data-version-change]") as HTMLElement
    expect(change).toHaveTextContent(/4\.2\.16\s*to\s*5\.1\.4/)
    expect(within(dialog).getByText("Release age")).toBeInTheDocument()
    expect(within(dialog).getByText("Known CVEs").nextElementSibling).toHaveTextContent(/1 high\s*1 medium\s*to\s*0/)
    expect(within(dialog).getByText("requirements.txt, line 3")).toBeInTheDocument()
    expect(within(dialog).getByText("django-5.1.4-py3-none-any.whl")).toBeInTheDocument()
    expect(screen.queryByRole("radio")).toBeNull()
    expect(screen.getByRole("button", { name: "Record" })).toHaveAttribute("aria-disabled", "true")
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: "Moved in branch django-5" } })
    fireEvent.click(screen.getByRole("button", { name: "Record" }))
    expect(onRecord).toHaveBeenCalledWith("Moved in branch django-5")
    fireEvent.click(screen.getByRole("button", { name: "Replace files" }))
    expect(onReplace).toHaveBeenCalled()
  })

  it("opens Jump with Keep and Jump to and records a reason", () => {
    const onRecord = vi.fn()
    const onKeep = vi.fn()
    const urllib3: PipPackage = {
      name: "urllib3", version: "1.26.20", files: ["requirements.txt"], pinnedAt: [{ file: "requirements.txt", line: 7 }], wheel: wheel("urllib3", "1.26.20"),
      cves: [{ id: "CVE-2025-50181", severity: "HIGH", fixedVersions: ["2.5.0"] }, { id: "CVE-2025-50182", severity: "MEDIUM", fixedVersions: ["2.5.0"] }],
    }
    render(<PipJumpPanel pkg={urllib3} reason="" choice={{ keep: "1.26.20", to: "2.5.0", age: "5 months", before: [0, 1, 1, 0, 0], after: [0, 0, 0, 0, 0], onKeep }} onRecord={onRecord} onReplace={() => {}} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByRole("heading", { name: "Major jump" })).toBeInTheDocument()
    expect(within(dialog).getByText("1.26.20").closest("[data-version-change]")).toHaveTextContent(/1\.26\.20\s*to\s*2\.5\.0/)
    expect(within(dialog).getByText("5 months")).toBeInTheDocument()
    expect(within(dialog).getByText("Known CVEs").nextElementSibling).toHaveTextContent(/1 high\s*1 medium\s*to\s*0/)
    expect(within(dialog).getByText("requirements.txt, line 7")).toBeInTheDocument()
    expect(within(dialog).getByRole("radio", { name: "Jump to 2.5.0" })).toHaveAttribute("aria-checked", "true")
    expect(screen.getByRole("button", { name: "Record" })).toHaveAttribute("aria-disabled", "true")
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: "urllib3 2 runs in our client tests" } })
    fireEvent.click(screen.getByRole("button", { name: "Record" }))
    expect(onRecord).toHaveBeenCalledWith("urllib3 2 runs in our client tests")
    fireEvent.click(within(dialog).getByRole("radio", { name: "Keep 1.26.20" }))
    expect(screen.queryByLabelText(/^Reason/)).toBeNull()
    fireEvent.click(screen.getByRole("button", { name: "Record" }))
    expect(onKeep).toHaveBeenCalled()
  })

  it("shows the fixing version, the files in full and the target in Decide for a fix with no wheel", () => {
    const FILE = "orjson-3.9.15-cp311-cp311-manylinux_2_34_x86_64.musllinux_1_2_x86_64.manylinux_2_17.whl"
    const orjson: PipPackage = {
      name: "orjson", version: "3.9.10", files: ["requirements.txt"], pinnedAt: [{ file: "requirements.txt", line: 6 }], wheel: wheel("orjson", "3.9.10"),
      cves: [{ id: "CVE-2024-27454", severity: "MEDIUM", fixedVersions: ["3.9.15"], noWheelFix: { version: "3.9.15", publishes: "other-platforms", files: [FILE] } }],
    }
    const target = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
    render(<PipDecidePanel pkg={orjson} kind="cve-without-fix" target={target} reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByText("Fix has no wheel for the target")).toBeInTheDocument()
    expect(within(dialog).getByText("Fixed in").nextElementSibling).toHaveTextContent(/^3\.9\.15 and later; the index publishes wheels for other platforms only:/)
    const file = within(dialog).getByText(FILE)
    expect(file.className).not.toMatch(/truncate/)
    expect(file.className).toMatch(/overflow-wrap:anywhere/)
    expect(within(dialog).getByText("Target").nextElementSibling).toHaveTextContent("Python 3.11.2 · linux x86_64 · glibc 2.28")
  })

  it("says the Python a fix needs in Decide when its Requires-Python refuses the target", () => {
    const soupsieve: PipPackage = {
      name: "soupsieve", version: "2.10", files: ["requirements.txt"], pinnedAt: [{ file: "requirements.txt", line: 9 }], wheel: wheel("soupsieve", "2.10"),
      cves: [{ id: "CVE-2026-1001", severity: "HIGH", fixedVersions: ["3.0.2"], noWheelFix: { version: "3.0.2", publishes: "requires-python", files: ["soupsieve-3.0.2-py3-none-any.whl"], requiresPython: ">=3.11.5", lowestPython: "3.11.5" } }],
    }
    const target = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
    render(<PipDecidePanel pkg={soupsieve} kind="cve-without-fix" target={target} reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByText("Fix needs Python >=3.11.5")).toBeInTheDocument()
    expect(within(dialog).queryByText("Fix has no wheel for the target")).toBeNull()
    expect(within(dialog).getByText("Fixed in").nextElementSibling).toHaveTextContent(/^3\.0\.2 and later; the fix needs Python >=3\.11\.5, the target runs 3\.11\.2:/)
    expect(dialog).not.toHaveTextContent(/other platforms/)
    expect(within(dialog).getByText("soupsieve-3.0.2-py3-none-any.whl")).toBeInTheDocument()
  })

  it("offers to use the Python a fix needs only when Requires-Python alone blocks it", () => {
    const needs = { version: "3.0.2", publishes: "requires-python" as const, requiresPython: ">=3.11.5", lowestPython: "3.11.5" }
    const soupsieve: PipPackage = {
      name: "soupsieve", version: "2.10", files: ["requirements.txt"], pinnedAt: [{ file: "requirements.txt", line: 9 }], wheel: wheel("soupsieve", "2.10"),
      cves: [{ id: "CVE-2026-1001", severity: "HIGH", fixedVersions: ["3.0.2"], noWheelFix: needs }],
    }
    const target = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
    const onRaise = vi.fn()
    const { rerender, unmount } = render(<PipDecidePanel pkg={soupsieve} kind="cve-without-fix" target={target} reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} raise={{ pending: false, onRaise }} />)
    const dialog = panel()
    fireEvent.click(within(dialog).getByRole("button", { name: "Use Python 3.11.5 and analyse again" }))
    expect(onRaise).toHaveBeenCalledWith("3.11.5")
    expect(within(dialog).getByText("The runtime that installs these packages must run Python 3.11.5 too.")).toBeInTheDocument()
    rerender(<PipDecidePanel pkg={soupsieve} kind="cve-without-fix" target={target} reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} raise={{ pending: false, onRaise, error: "analysis 20261211T100000Z is queued or running" }} />)
    expect(within(panel()).getByText("analysis 20261211T100000Z is queued or running")).toBeInTheDocument()
    unmount()
    const unreadable = { ...soupsieve, cves: [{ ...soupsieve.cves[0], noWheelFix: { ...needs, lowestPython: undefined } }] }
    render(<PipDecidePanel pkg={unreadable} kind="cve-without-fix" target={target} reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} raise={{ pending: false, onRaise }} />)
    expect(within(panel()).queryByRole("button", { name: /^Use Python/ })).toBeNull()
  })

  it("offers no Python when another fix of the package lacks a wheel for the platform", () => {
    const soupsieve: PipPackage = {
      name: "soupsieve", version: "2.10", files: ["requirements.txt"], pinnedAt: [{ file: "requirements.txt", line: 9 }], wheel: wheel("soupsieve", "2.10"),
      cves: [
        { id: "CVE-2026-1001", severity: "HIGH", fixedVersions: ["3.0.2"], noWheelFix: { version: "3.0.2", publishes: "requires-python", requiresPython: ">=3.11.5", lowestPython: "3.11.5" } },
        { id: "CVE-2026-1002", severity: "HIGH", fixedVersions: ["4.0"], noWheelFix: { version: "4.0", publishes: "other-platforms" } },
      ],
    }
    const target = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
    render(<PipDecidePanel pkg={soupsieve} kind="cve-without-fix" target={target} reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} raise={{ pending: false, onRaise: vi.fn() }} />)
    expect(within(panel()).queryByRole("button", { name: /^Use Python/ })).toBeNull()
  })

  it("explains CVE and yanked in Decide and major jump in Jump", () => {
    const { unmount } = render(<PipDecidePanel pkg={{ ...requests, cves: ecdsa.cves }} kind="yanked" reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} />)
    expect(within(panel()).getAllByRole("button", { name: "What a yanked release is" })).toHaveLength(1)
    unmount()
    const second = render(<PipDecidePanel pkg={ecdsa} kind="cve-without-fix" reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} />)
    expect(within(panel()).getAllByRole("button", { name: "What a CVE is" })).toHaveLength(1)
    second.unmount()
    render(<PipJumpPanel pkg={django} reason="" onRecord={() => {}} onReplace={() => {}} onClose={() => {}} />)
    const change = within(panel()).getByText("4.2.16").closest("[data-version-change]") as HTMLElement
    expect(within(change.parentElement as HTMLElement).getAllByRole("button", { name: "What a major jump is" })).toHaveLength(1)
  })
})

const digest = "a5d74eda0b6c3f1e9d2a7c4b8e5f6a1d3c9b7e2f4a6d8c1b5e3f7a9dfdc0b4d9"
const colord: Signalled = {
  name: "colord", version: "2.9.4", direct: true, published: "2026-11-29T09:12:44Z", dates: ["2021-04-02", "2023-09-21"],
  signals: [
    {
      kind: "new-publisher", seen: "2026-12-02", source: { kind: "registry", host: "registry.npmjs.org" },
      facts: { publisher: "colord-release", published: "2026-11-29T09:12:44Z", earlier: [{ from: "2.0.0", to: "2.9.3", count: 40, firstDate: "2021-04-02", lastDate: "2023-09-21", publisher: "omgovich" }], earlierCount: 40 },
    },
    {
      kind: "provenance-gone", seen: "2026-12-02", source: { kind: "registry", host: "registry.npmjs.org" },
      facts: { attested: false, before: { version: "2.9.3", repository: "omgovich/colord", workflow: "release.yml", statement: digest } },
    },
  ],
}
const tarFs: Signalled = {
  name: "tar-fs", version: "2.1.4", direct: false, path: ["puppeteer", "@puppeteer/browsers"], published: "2026-11-26T08:00:00Z",
  signals: [
    {
      kind: "new-publisher", seen: "2026-12-02", source: { kind: "registry", host: "registry.npmjs.org" },
      facts: { publisher: "tarfs-maint", earlier: [{ from: "1.0.0", to: "2.1.3", count: 31, firstDate: "2014-08-02", lastDate: "2025-06-01", publisher: "mafintosh" }], earlierCount: 31 },
    },
  ],
}
const tarFsOffer = { version: "2.1.3", held: "2.1.1", cves: ["CVE-2025-59343"] }

describe("SignalDecidePanel", () => {
  it("offers Carry or Keep on a direct dependency", () => {
    const onRecord = vi.fn()
    render(<SignalDecidePanel item={colord} held="2.9.3" flow="update" reason="" onRecord={onRecord} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByRole("radio", { name: "Carry 2.9.4" })).toHaveAttribute("aria-checked", "true")
    expect(within(dialog).queryByRole("radio", { name: /^Pin/ })).toBeNull()
    expect(within(dialog).getByText("Direct dependency")).toBeInTheDocument()
    fireEvent.click(within(dialog).getByRole("radio", { name: "Keep 2.9.3" }))
    expect(screen.queryByLabelText(/^Reason/)).toBeNull()
    expect(within(dialog).getByText("The archive keeps colord 2.9.3.")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Record" }))
    expect(onRecord).toHaveBeenCalledWith("keep", "")
  })

  it("records Keep with an empty reason, even after a reason was written for Carry", () => {
    const onRecord = vi.fn()
    render(<SignalDecidePanel item={colord} held="2.9.3" flow="update" reason="" onRecord={onRecord} onClose={() => {}} />)
    const dialog = panel()
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: "Moved to an org account" } })
    fireEvent.click(within(dialog).getByRole("radio", { name: "Keep 2.9.3" }))
    fireEvent.click(screen.getByRole("button", { name: "Record" }))
    expect(onRecord).toHaveBeenCalledWith("keep", "")
  })

  it("offers no Keep when the project already holds the signalled version", () => {
    render(<SignalDecidePanel item={colord} held="2.9.4" flow="update" reason="" onRecord={() => {}} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).queryByRole("radio", { name: /^Keep/ })).toBeNull()
    expect(within(dialog).queryByText(/^Keep/)).toBeNull()
    expect(screen.getByLabelText(/^Reason/)).toBeInTheDocument()
  })

  it("offers Carry or Back to Check on an add's package", () => {
    const onRecord = vi.fn()
    const onBack = vi.fn()
    render(<SignalDecidePanel item={colord} flow="add" reason="" onRecord={onRecord} onBack={onBack} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).queryByRole("radio", { name: /^(Keep|Pin)/ })).toBeNull()
    fireEvent.click(within(dialog).getByRole("button", { name: "Back to Check" }))
    expect(onBack).toHaveBeenCalled()
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: " Moved to an org account " } })
    fireEvent.click(screen.getByRole("button", { name: "Record" }))
    expect(onRecord).toHaveBeenCalledWith("carry", "Moved to an org account")
  })

  it("offers Carry or Pin on a hidden dependency", () => {
    const onRecord = vi.fn()
    const { unmount } = render(<SignalDecidePanel item={tarFs} offer={tarFsOffer} flow="update" reason="" onRecord={onRecord} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByRole("radio", { name: "Carry 2.1.4" })).toHaveAttribute("aria-checked", "true")
    expect(within(dialog).queryByRole("radio", { name: /^Keep/ })).toBeNull()
    expect(within(dialog).getByText("Hidden dependency")).toBeInTheDocument()
    expect(within(dialog).getByText("puppeteer › @puppeteer/browsers")).toBeInTheDocument()
    fireEvent.click(within(dialog).getByRole("radio", { name: "Pin 2.1.3" }))
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: "Held until tarfs-maint is confirmed" } })
    fireEvent.click(screen.getByRole("button", { name: "Record" }))
    expect(onRecord).toHaveBeenCalledWith("pin", "Held until tarfs-maint is confirmed")
    unmount()
    render(<SignalDecidePanel item={tarFs} offer={tarFsOffer} flow="pip" reason="" onRecord={() => {}} onClose={() => {}} />)
    expect(within(panel()).queryByRole("radio")).toBeNull()
    expect(screen.getByLabelText(/^Reason/)).toBeInTheDocument()
  })

  it("disables Pin with its cause", () => {
    const cause = "No version by an earlier publisher meets every range that asks for tar-fs."
    render(<SignalDecidePanel item={tarFs} offer={{ held: "2.1.1", cause }} flow="update" reason="" onRecord={() => {}} onClose={() => {}} />)
    const pin = within(panel()).getByRole("radio", { name: "Pin" })
    expect(pin).toHaveAttribute("aria-disabled", "true")
    expect(pin).toHaveAccessibleDescription(cause)
    fireEvent.click(pin)
    expect(pin).toHaveAttribute("aria-checked", "false")
    expect(within(panel()).getByRole("radio", { name: "Carry 2.1.4" })).toHaveAttribute("aria-checked", "true")
  })

  it("says under Pin the held version's CVEs fixed above it", () => {
    const { unmount } = render(<SignalDecidePanel item={tarFs} offer={tarFsOffer} flow="update" reason="" onRecord={() => {}} onClose={() => {}} />)
    expect(screen.queryByText("CVE-2025-59343")).toBeNull()
    fireEvent.click(within(panel()).getByRole("radio", { name: "Pin 2.1.3" }))
    const cves = within(panel()).getByText("Known CVEs of 2.1.1 fixed above 2.1.3").parentElement as HTMLElement
    expect(within(cves).getByText("CVE-2025-59343")).toBeInTheDocument()
    unmount()
    render(<SignalDecidePanel item={tarFs} offer={{ version: "2.1.3" }} flow="update" reason="" onRecord={() => {}} onClose={() => {}} />)
    fireEvent.click(within(panel()).getByRole("radio", { name: "Pin 2.1.3" }))
    expect(within(panel()).getByText("Known once analysed")).toBeInTheDocument()
  })

  it("folds the attestation's digest and copies it", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true })
    render(<SignalDecidePanel item={colord} held="2.9.3" flow="update" reason="" onRecord={() => {}} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByText("Attestation of 2.9.3")).toBeInTheDocument()
    expect(within(dialog).getByText("omgovich/colord, release.yml")).toBeInTheDocument()
    const fold = within(dialog).getByRole("button", { name: /^Statement sha256/ })
    expect(fold).toHaveAttribute("aria-expanded", "false")
    expect(fold).toHaveTextContent("a5d74eda")
    expect(fold).toHaveTextContent("fdc0b4d9")
    expect(fold).not.toHaveTextContent(digest)
    fireEvent.click(fold)
    expect(fold).toHaveAttribute("aria-expanded", "true")
    fireEvent.click(within(dialog).getByRole("button", { name: "Copy Statement sha256" }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(digest))
  })

  it("covers a package's two signals with one reason", () => {
    const onRecord = vi.fn()
    render(<SignalDecidePanel item={colord} held="2.9.3" flow="update" reason="" onRecord={onRecord} onClose={() => {}} />)
    const dialog = panel()
    expect(within(dialog).getByText("2 signals")).toBeInTheDocument()
    expect(within(dialog).getByText("Publisher of 2.9.4")).toBeInTheDocument()
    expect(within(dialog).getByText("Provenance")).toBeInTheDocument()
    expect(within(dialog).getByText("None on 2.9.4")).toBeInTheDocument()
    expect(screen.getAllByLabelText(/^Reason/)).toHaveLength(1)
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: "Releases moved to an org account" } })
    fireEvent.click(screen.getByRole("button", { name: "Record" }))
    expect(onRecord).toHaveBeenCalledTimes(1)
    expect(onRecord).toHaveBeenCalledWith("carry", "Releases moved to an org account")
  })
})

describe("Pin from the review", () => {
  const signalled = {
    ...analysis,
    result: { ...analysis.result!, signals: [tarFs], pinOffers: { "tar-fs@2.1.4": tarFsOffer } },
  } as Analysis
  const answer = (needs: { kind: string; dependencies: string[]; version: string; from?: string; covered: boolean }[]) => ({ ready: false, needs, refusals: [], reasonProblems: [], signed: { added: [], moves: [], peers: [] } })
  const renderWith = (shown: Analysis) =>
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })}>
        <ReviewScreen project={{ ...project, analyses: [shown] }} analysis={shown} onNavigateStep={() => {}} />
      </QueryClientProvider>,
    )

  it("queues the pinned analysis and opens Analyse", async () => {
    vi.mocked(checkReview).mockResolvedValue(answer([{ kind: "signal", dependencies: ["tar-fs@2.1.4"], version: "2.1.4", covered: false }]))
    vi.mocked(queueAnalysis).mockResolvedValue({ id: "20261124T110000Z", projectId: "demo", state: "queued", createdAt: "2026-11-24T11:00:00Z" } as Analysis)
    renderWith(signalled)
    fireEvent.click(within(await waitFor(() => rowOf("tar-fs"))).getByRole("button", { name: /Decide/ }))
    fireEvent.click(within(panel()).getByRole("radio", { name: "Pin 2.1.3" }))
    fireEvent.change(within(panel()).getByLabelText(/^Reason/), { target: { value: " Held until tarfs-maint is confirmed " } })
    fireEvent.click(within(panel()).getByRole("button", { name: "Record" }))
    await waitFor(() => expect(navigate).toHaveBeenCalledWith({ to: "/crossings/$projectId", params: { projectId: "demo" }, search: { analysis: "20261124T110000Z" } }))
    expect(queueAnalysis).toHaveBeenCalledWith("demo", signalled.id, undefined, [{ name: "tar-fs", version: "2.1.3", reason: "Held until tarfs-maint is confirmed" }])
  })

  it("shows a pin's reason as given and sends it with the check", async () => {
    const pinned = { ...analysis, result: { ...analysis.result!, pins: [{ name: "tar-fs", from: "2.1.4", to: "2.1.3", path: ["puppeteer", "@puppeteer/browsers"], reason: "Held until tarfs-maint is confirmed" }] } } as Analysis
    vi.mocked(checkReview).mockResolvedValue(answer([{ kind: "pin", dependencies: ["tar-fs"], version: "2.1.3", from: "2.1.4", covered: true }]))
    renderWith(pinned)
    const pins = await screen.findByRole("region", { name: "1 pinned hidden dependency" })
    expect(within(pins).getByText("tar-fs")).toBeInTheDocument()
    expect(within(pins).getByText("Held until tarfs-maint is confirmed")).toBeInTheDocument()
    const body = vi.mocked(checkReview).mock.calls[0][2]
    expect(body.reasons).toContainEqual({ kind: "pin", dependencies: ["tar-fs"], text: "Held until tarfs-maint is confirmed" })
  })
})
