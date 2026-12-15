import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { cancelAnalysis, getAnalysisLog, listProjects, queueAnalysis, type Analysis, type Missing, type MissingDependency, type Project, type ProjectSummary } from "@/api/projects"
import { useJobEvents } from "@/hooks/use-job-events"
import { crossingDay } from "@/lib/crossings"
import { analysisEventsReducer, initialAnalysisEventsState, type AnalysisEventsState, type JobEvent } from "@/lib/analysisEvents"

import { AnalysisScreen, analysisCause } from "./analysis-screen"

vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => vi.fn(),
  Link: ({ children, to, params, search, ...rest }: { children: ReactNode; to: string; params?: Record<string, string>; search?: Record<string, string> }) => (
    <a href={`${Object.entries(params ?? {}).reduce((path, [key, value]) => path.replace(`$${key}`, value), to)}${search ? `?${new URLSearchParams(search)}` : ""}`} {...rest}>
      {children}
    </a>
  ),
}))
vi.mock("@/hooks/use-job-events", () => ({ useJobEvents: vi.fn() }))
vi.mock("@/api/projects", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/projects")>()),
  cancelAnalysis: vi.fn(),
  getAnalysisLog: vi.fn(),
  listProjects: vi.fn(),
  queueAnalysis: vi.fn(),
}))

const ID = "20261126T140500Z"
const LONG_NAME = "customer-onboarding-portal-frontend-next"

const analysisIn = (state: string, more: Partial<Analysis> = {}) =>
  ({ id: ID, projectId: "web-portal", state, createdAt: "2026-11-26T14:05:00Z", ...more }) as Analysis
const projectWith = (analysis: Analysis) => ({ id: "web-portal", name: "web-portal", ecosystem: "npm", analyses: [analysis] }) as Project

// Folds the events a job emits through the real reducer, each received a second after the last.
const ran = (events: JobEvent[]): AnalysisEventsState =>
  events.reduce((state, event, i) => analysisEventsReducer(state, event, new Date(2026, 10, 26, 14, 11, i % 60)), initialAnalysisEventsState)
const ended = (...names: string[]): JobEvent[] => names.map((name) => ({ kind: "step", job: "3", storeId: ID, data: { name, state: "done", durationMs: 12_000 } }))
const BEFORE_CANDIDATES = ended("validate", "prepare-tools", "resolve-project", "scan-project", "list-candidates")
const tried = (done: number, total: number, estimatedRemainingMs?: number): JobEvent => ({
  kind: "progress",
  job: "3",
  storeId: ID,
  data: { step: "resolve-candidates", done, total, ...(estimatedRemainingMs === undefined ? {} : { estimatedRemainingMs }) },
})

let events: Record<string, AnalysisEventsState> = {}

function renderScreen(analysis: Analysis, { onNavigateStep = vi.fn(), onChanged = vi.fn(), project = projectWith } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const ui = (shown: Analysis) => (
    <QueryClientProvider client={client}>
      <AnalysisScreen projectId={project(shown).id} project={project(shown)} analysis={shown} onChanged={onChanged} onNavigateStep={onNavigateStep} />
    </QueryClientProvider>
  )
  const utils = render(ui(analysis))
  return { ...utils, show: (next: Analysis) => utils.rerender(ui(next)), onNavigateStep, onChanged }
}

const counted = (text: string) => screen.getByText((_, element) => element?.tagName === "P" && element.textContent === text)

beforeEach(() => {
  events = {}
  vi.mocked(useJobEvents).mockReset().mockImplementation((id: string) => events[id] ?? initialAnalysisEventsState)
  vi.mocked(cancelAnalysis).mockReset()
  vi.mocked(queueAnalysis).mockReset().mockResolvedValue(analysisIn("queued", { id: "20261126T150000Z" }))
  vi.mocked(listProjects).mockReset()
  vi.mocked(getAnalysisLog).mockReset().mockResolvedValue("")
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe("a running analysis", () => {
  it("titles the time left and counts newer versions tried", () => {
    const long = `webpack-dev-server@5.2.2 does not resolve: ${"x".repeat(557)}`
    events[ID] = ran([...BEFORE_CANDIDATES, { kind: "log", job: "3", storeId: ID, data: { line: long } }, tried(212, 486, 300_000)])
    renderScreen(analysisIn("running"))

    const title = screen.getByRole("heading", { level: 1, name: "About 5 minutes left" })
    expect(title).toHaveAttribute("aria-live", "polite")
    expect(counted("212 of 486 newer versions tried")).toBeInTheDocument()
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "44")
    const log = screen.getByRole("region", { name: "Log" })
    expect(screen.getByRole("button", { name: "Log 6 lines" })).toHaveAttribute("aria-expanded", "true")
    expect(screen.getByText("Live")).toBeInTheDocument()
    // The 600-character line is kept whole and wraps; nothing truncates it.
    expect(long).toHaveLength(600)
    const line = within(log).getByText(long)
    expect(line.className).not.toMatch(/truncate|ellipsis|line-clamp/)
    expect(within(log).getAllByText("candidate").length).toBeGreaterThan(0)
    expect(screen.getByText("Keeps running if you leave this page")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument()
  })

  it("says Estimating time left over a still track", () => {
    events[ID] = ran(ended("validate", "prepare-tools", "resolve-project"))
    renderScreen(analysisIn("running"))

    expect(screen.getByRole("heading", { level: 1, name: "Estimating time left" })).toBeInTheDocument()
    expect(counted("Scanning the project")).toBeInTheDocument()
    const track = screen.getByRole("progressbar")
    expect(track).not.toHaveAttribute("aria-valuenow")
    expect(track).toHaveAttribute("data-estimating")
  })

  it("draws the striped track still", () => {
    events[ID] = ran(ended("validate"))
    renderScreen(analysisIn("running"))

    const track = screen.getByRole("progressbar")
    for (const element of [track, ...track.querySelectorAll("*")]) {
      expect(element.getAttribute("class") ?? "").not.toMatch(/animate|transition/)
      expect((element as HTMLElement).style.animation).toBe("")
    }
  })

  it("asks in place and focuses Keep running", () => {
    events[ID] = ran([...BEFORE_CANDIDATES, tried(212, 486, 300_000)])
    renderScreen(analysisIn("running"))

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }))

    expect(cancelAnalysis).not.toHaveBeenCalled()
    expect(screen.getByText("The work so far stops here. Your package.json is kept.")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Keep running" })).toHaveFocus()
    expect(screen.queryByText("Keeps running if you leave this page")).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: "Keep running" }))
    expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus()
    expect(screen.queryByRole("button", { name: "Cancel analysis" })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }))
    fireEvent.click(screen.getByRole("button", { name: "Cancel analysis" }))
    expect(cancelAnalysis).toHaveBeenCalledWith("web-portal", ID)
  })

  it("shows Cancelling with its width kept", async () => {
    vi.mocked(cancelAnalysis).mockReturnValue(new Promise(() => {}))
    events[ID] = ran([...BEFORE_CANDIDATES, tried(212, 486, 300_000)])
    renderScreen(analysisIn("running"))

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }))
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Cancel analysis" }))
    })

    const cancelling = screen.getByRole("button", { name: "Cancelling" })
    expect(cancelling).toHaveAttribute("aria-disabled", "true")
    // Both words sit in the button, the one not shown kept for its width only.
    expect([...cancelling.querySelectorAll("span[aria-hidden='true']")].map((span) => span.textContent)).toContain("Cancel")
    expect(screen.queryByText("Keeps running if you leave this page")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Keep running" })).not.toBeInTheDocument()
  })

  it("keeps one progress node through the run", () => {
    events[ID] = ran(ended("validate", "prepare-tools"))
    const { show } = renderScreen(analysisIn("running"))
    const before = [screen.getByRole("heading", { level: 1 }), screen.getByRole("progressbar"), screen.getByRole("region", { name: "Log" })]

    events[ID] = ran([...BEFORE_CANDIDATES, tried(30, 486, 1_200_000)])
    show(analysisIn("running"))
    events[ID] = ran([...BEFORE_CANDIDATES, tried(212, 486, 300_000), ...ended("resolve-candidates")])
    show(analysisIn("running"))

    expect(screen.getByRole("heading", { level: 1 })).toBe(before[0])
    expect(screen.getByRole("progressbar")).toBe(before[1])
    expect(screen.getByRole("region", { name: "Log" })).toBe(before[2])
  })

  it("opens Review when the analysis ends done", () => {
    events[ID] = ran([...BEFORE_CANDIDATES, tried(486, 486, 0)])
    const { show, onNavigateStep } = renderScreen(analysisIn("running"))
    expect(onNavigateStep).not.toHaveBeenCalled()

    show(analysisIn("done"))

    expect(onNavigateStep).toHaveBeenCalledWith("review")
    expect(onNavigateStep).toHaveBeenCalledTimes(1)
  })

  it("stays on an analysis that had ended before the page opened, with Review one press away", () => {
    const { onNavigateStep } = renderScreen(analysisIn("done"))

    expect(onNavigateStep).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("button", { name: "Review" }))
    expect(onNavigateStep).toHaveBeenCalledWith("review")
  })
})

describe("a queued analysis", () => {
  const RUNNING_ID = "20261126T135000Z"
  const summary = (id: string, name: string, state: string, createdAt: string, storeId = `${id}-analysis`) =>
    ({ id, name, ecosystem: "npm", lastAnalysis: { id: storeId, projectId: id, state, createdAt } }) as ProjectSummary
  const running = summary("billing-api", LONG_NAME, "running", "2026-11-26T13:50:00Z", RUNNING_ID)
  const self = { id: "web-portal", name: "web-portal", ecosystem: "npm", lastAnalysis: analysisIn("queued") } as ProjectSummary

  beforeEach(() => {
    events[RUNNING_ID] = ran([
      ...ended("validate", "prepare-tools", "resolve-project", "scan-project", "list-candidates").map((e) => ({ ...e, storeId: RUNNING_ID })),
      { ...tried(401, 486, 180_000), storeId: RUNNING_ID },
    ])
  })

  it("gives a start time only when no job waits before this one", async () => {
    vi.mocked(listProjects).mockResolvedValue([self, running, summary("kiosk-ui", "kiosk-ui", "queued", "2026-11-26T14:10:00Z")])
    const first = renderScreen(analysisIn("queued"))
    expect(await screen.findByRole("heading", { level: 1, name: "Starts in about 3 minutes" })).toBeInTheDocument()
    first.unmount()

    // The title reads the same before the list arrives, so each case waits for the running crossing first.
    vi.mocked(listProjects).mockResolvedValue([self, running, summary("kiosk-ui", "kiosk-ui", "queued", "2026-11-26T14:00:00Z")])
    const second = renderScreen(analysisIn("queued"))
    await screen.findByRole("link", { name: /^Open / })
    expect(screen.getByRole("heading", { level: 1, name: "Waits for the running job" })).toBeInTheDocument()
    second.unmount()

    events[RUNNING_ID] = ran(ended("validate").map((e) => ({ ...e, storeId: RUNNING_ID })))
    vi.mocked(listProjects).mockResolvedValue([self, running])
    renderScreen(analysisIn("queued"))
    await screen.findByRole("link", { name: /^Open / })
    expect(screen.getByRole("heading", { level: 1, name: "Waits for the running job" })).toBeInTheDocument()
  })

  it("names the crossing that runs now with Open", async () => {
    vi.mocked(listProjects).mockResolvedValue([self, running])
    renderScreen(analysisIn("queued"))

    const name = `${LONG_NAME} · ${crossingDay("2026-11-26T13:50:00Z")}`
    const row = (await screen.findByRole("link", { name: `Open ${name}` })).closest("li") as HTMLElement
    expect(within(row).getByText(name)).toBeInTheDocument()
    expect(within(row).getByText("Analysing")).toBeInTheDocument()
    expect(within(row).getByText((_, element) => element?.tagName === "P" && element.textContent === "401 of 486 newer versions tried")).toBeInTheDocument()
    expect(within(row).getByRole("link", { name: `Open ${name}` })).toHaveAttribute("href", "/crossings/billing-api")
    expect(vi.mocked(useJobEvents)).toHaveBeenCalledWith(RUNNING_ID, true, expect.any(Function))
    // Nothing has started here: no log and no bar, and Cancel takes it out of the queue.
    expect(screen.queryByRole("progressbar")).not.toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Log" })).not.toBeInTheDocument()
    expect(screen.getByText("Keeps its place if you leave this page")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }))
    expect(screen.getByRole("button", { name: "Keep its place" })).toHaveFocus()
  })
})

describe("a stopped analysis", () => {
  const failed = (step: string, message: string) => analysisIn("failed", { failure: { step, message } })

  it("names the package and version of a pinned version not on npm, with Replace package.json", async () => {
    const raw = "ERR_PNPM_NO_MATCHING_VERSION No matching version found for @typescript-eslint/eslint-plugin@8.46.9"
    vi.mocked(getAnalysisLog).mockResolvedValue(`pnpm: ${raw}\n`)
    renderScreen(failed("resolve-project", `resolve project: pnpm install: ${raw}: exit status 1`))

    expect(screen.getByRole("heading", { level: 1, name: "Analysis stopped" })).toBeInTheDocument()
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("A pinned version is not on npm")).toBeInTheDocument()
    expect(within(cause).getByText("1 package")).toBeInTheDocument()
    expect(within(cause).getByText("@typescript-eslint/eslint-plugin")).toBeInTheDocument()
    expect(within(cause).getByText("8.46.9")).toBeInTheDocument()
    expect(within(cause).getByRole("link", { name: "Replace package.json" })).toHaveAttribute("href", "/update")
    expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument()
    await screen.findByRole("button", { name: "Log 1 line" })
    expect(screen.queryByText(raw, { exact: false })).not.toBeInTheDocument()
  })

  it("names the host of a fetch with no answer, with Retry and the run's duration", async () => {
    events[ID] = ran([...ended("validate", "prepare-tools"), { kind: "step", job: "3", storeId: ID, data: { name: "resolve-project", state: "failed", durationMs: 48_000, error: "x" } }])
    const { onChanged } = renderScreen(
      failed(
        "resolve-project",
        "resolve project: pnpm install: ERR_PNPM_META_FETCH_FAIL GET https://registry.npmjs.org/react: request to https://registry.npmjs.org/react failed, reason: connect ETIMEDOUT 104.16.2.35:443: exit status 1",
      ),
    )

    expect(counted("After 1 min 12 s. Your package.json is kept.")).toBeInTheDocument()
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("No answer from registry.npmjs.org")).toBeInTheDocument()
    fireEvent.click(within(cause).getByRole("button", { name: "Retry" }))
    await vi.waitFor(() => expect(queueAnalysis).toHaveBeenCalledWith("web-portal", ID))
    await vi.waitFor(() => expect(onChanged).toHaveBeenCalled())
    expect(await screen.findByText("See your administrators")).toBeInTheDocument()
  })

  it("shows an unmapped cause by its first line", () => {
    renderScreen(failed("rank", "write ranking.json: no space left on device\nsecond line of the cause"))

    expect(within(screen.getByRole("alert")).getByText("write ranking.json: no space left on device")).toBeInTheDocument()
    expect(screen.queryByText("second line of the cause", { exact: false })).not.toBeInTheDocument()
    expect(within(screen.getByRole("alert")).getByRole("button", { name: "Retry" })).toBeInTheDocument()
  })

  it("names the step of an analysis that recorded no cause", () => {
    renderScreen(failed("scan-project", ""))

    expect(within(screen.getByRole("alert")).getByText(/It stopped while scanning the project\./)).toBeInTheDocument()
  })

  it("uses no red for a cancel", async () => {
    const { container } = renderScreen(analysisIn("cancelled"))

    expect(screen.getByRole("heading", { level: 1, name: "Analysis cancelled" })).toBeInTheDocument()
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
    expect(container.querySelector("[class*='bad']")).toBeNull()
    expect(screen.queryByText("See your administrators")).not.toBeInTheDocument()
    const actions = [...container.querySelectorAll("a, button")].slice(-2).map((element) => element.textContent)
    expect(actions).toEqual(["Replace package.json", "Start again"])
    fireEvent.click(screen.getByRole("button", { name: "Start again" }))
    await vi.waitFor(() => expect(queueAnalysis).toHaveBeenCalledWith("web-portal", ID))
  })

  it("says the package.json is kept once when a restart stopped the analysis", () => {
    const { container } = renderScreen(analysisIn("failed", { failure: undefined }))

    expect(screen.getByRole("heading", { level: 1, name: "Analysis stopped" })).toBeInTheDocument()
    expect(container.textContent?.split("Your package.json is kept.").length).toBe(2)
  })

  it("offers Start again after an interruption", () => {
    renderScreen(analysisIn("interrupted"))

    expect(screen.getByRole("heading", { level: 1, name: "Analysis interrupted" })).toBeInTheDocument()
    expect(screen.getByText("The server restarted while it ran. Your package.json is kept.")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Start again" })).toBeInTheDocument()
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("says the server restarted before it started", () => {
    renderScreen(analysisIn("interrupted", { neverStarted: true }))

    expect(screen.getByRole("heading", { level: 1, name: "Analysis interrupted" })).toBeInTheDocument()
    expect(screen.getByText("The server restarted before it started. Your package.json is kept.")).toBeInTheDocument()
    expect(screen.queryByText(/while it ran/)).not.toBeInTheDocument()
  })

  it("keeps the running wording for an analysis interrupted while it ran", () => {
    renderScreen(analysisIn("interrupted", { neverStarted: false }))

    expect(screen.getByText("The server restarted while it ran. Your package.json is kept.")).toBeInTheDocument()
    expect(screen.queryByText(/before it started/)).not.toBeInTheDocument()
  })

  it("offers Start again and Replace for an analysis that never started", async () => {
    const { container } = renderScreen(analysisIn("interrupted", { neverStarted: true, add: { alone: false, packages: [{ name: "zod", version: "3.23.8" }] } }))

    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
    const actions = [...container.querySelectorAll("a, button")].slice(-2).map((element) => element.textContent)
    expect(actions).toEqual(["Back to Check", "Start again"])
    fireEvent.click(screen.getByRole("button", { name: "Start again" }))
    await vi.waitFor(() => expect(queueAnalysis).toHaveBeenCalledWith("web-portal", ID))
  })

  it("moves the focus to the new state's heading after Start again", async () => {
    const { show, onChanged } = renderScreen(analysisIn("interrupted", { neverStarted: true }))
    const start = screen.getByRole("button", { name: "Start again" })
    start.focus()
    fireEvent.click(start)
    await vi.waitFor(() => expect(onChanged).toHaveBeenCalled())
    show(analysisIn("queued", { id: "20261126T150000Z" }))
    await vi.waitFor(() => expect(screen.getByRole("heading", { level: 1 })).toHaveFocus())
  })

  it("offers no Log when the log is empty", async () => {
    renderScreen(analysisIn("interrupted", { neverStarted: true }))
    await vi.waitFor(() => expect(getAnalysisLog).toHaveBeenCalled())
    await vi.waitFor(() => expect(screen.queryByRole("button", { name: /^Log/ })).not.toBeInTheDocument())
    expect(screen.queryByRole("region", { name: "Log" })).not.toBeInTheDocument()
  })
})

describe("a dependency the registry lacks", () => {
  // pnpm's words, captured on pnpm 10.34.5 against registry.npmjs.org, with the package names changed.
  const NO_VERSION =
    "resolve project: pnpm install:  ERR_PNPM_NO_MATCHING_VERSION  No matching version found for xlsx@0.20.3 while fetching it from https://registry.npmjs.org/: exit status 1"
  const FETCH_404 = "resolve project: pnpm install:  ERR_PNPM_FETCH_404  GET https://registry.npmjs.org/ghost-pad: Not Found - 404: exit status 1"
  const dep = (name: string, version: string, more: Partial<MissingDependency> = {}): MissingDependency => ({ name, version, registry: "registry.npmjs.org", direct: true, ...more })
  const stopped = (dependencies: MissingDependency[], more: Partial<Missing> = {}, message = NO_VERSION) =>
    analysisIn("failed", { failure: { step: "resolve-project", message, missing: { dependencies, count: dependencies.length, direct: 24, offered: true, ...more } } })

  it("titles one missing dependency with the registry's host", () => {
    renderScreen(stopped([dep("xlsx", "0.20.3")]))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("A dependency is not on registry.npmjs.org")).toBeInTheDocument()
    expect(within(cause).getByText("1 dependency")).toBeInTheDocument()
    expect(within(cause).getByText("xlsx")).toBeInTheDocument()
    expect(within(cause).getByText("0.20.3")).toBeInTheDocument()
    expect(within(cause).getByText(/sealift asked registry\.npmjs\.org; a retry gives the same answer\./)).toBeInTheDocument()
    expect(within(cause).getByText(/the archive will not carry it\./)).toBeInTheDocument()
    expect(within(cause).getByRole("button", { name: "Analyse without xlsx" })).toBeInTheDocument()
  })

  it("counts several and offers Analyse without these", () => {
    renderScreen(stopped([dep("ghost-pad", "1.0.0", { unknown: true }), dep("left-padd", "1.3.0", { unknown: true }), dep("xlsx", "0.20.3")]))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("3 dependencies are not on registry.npmjs.org")).toBeInTheDocument()
    expect(within(cause).getByText("3 dependencies")).toBeInTheDocument()
    expect(within(cause).getAllByRole("listitem").map((item) => item.textContent)).toEqual(["ghost-pad 1.0.0", "left-padd 1.3.0", "xlsx 0.20.3"])
    expect(within(cause).getByText(/the archive will not carry them\./)).toBeInTheDocument()
    expect(within(cause).getByRole("button", { name: "Analyse without these 3" })).toBeInTheDocument()
  })

  it("offers Analyse without as the primary beside Replace package.json", () => {
    renderScreen(stopped([dep("xlsx", "0.20.3")]))
    const cause = screen.getByRole("alert")
    const replace = within(cause).getByRole("link", { name: "Replace package.json" })
    const without = within(cause).getByRole("button", { name: "Analyse without xlsx" })
    expect(replace).toHaveAttribute("href", "/update")
    expect(replace.compareDocumentPosition(without) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(without).toHaveClass("bg-ink")
    expect(replace).toHaveClass("border-rule-2")
    expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument()
    expect(screen.queryByText(/leave out/i)).not.toBeInTheDocument()
  })

  it("names a dependency of a dependency with Replace only", () => {
    renderScreen(stopped([dep("left-pad", "^9.0.0", { direct: false, askedBy: "pad-all@1.0.0" })], { offered: false }))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("A dependency is not on registry.npmjs.org")).toBeInTheDocument()
    expect(within(cause).getByText("left-pad")).toBeInTheDocument()
    expect(within(cause).getByText("^9.0.0")).toBeInTheDocument()
    expect(within(cause).getByText(/pad-all@1\.0\.0 asks for it/)).toBeInTheDocument()
    expect(within(cause).getByRole("link", { name: "Replace package.json" })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Analyse without/ })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument()
  })

  it("says n of m and offers Retry when too many are missing", () => {
    const many = Array.from({ length: 12 }, (_, i) => dep(`pkg-${String(i).padStart(2, "0")}`, "1.0.0"))
    renderScreen(stopped(many, { offered: false, direct: 20 }))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("12 of 20 dependencies are not on registry.npmjs.org")).toBeInTheDocument()
    expect(within(cause).getByText(/another registry than expected/)).toBeInTheDocument()
    expect(within(cause).getByRole("button", { name: "Retry" })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Analyse without/ })).not.toBeInTheDocument()
  })

  it.each([
    ["exactly half the set", 3, 6],
    ["more than 10 of a large set", 11, 30],
  ])("says n of m and offers Retry with %s missing", (_, count, direct) => {
    const many = Array.from({ length: count }, (_, i) => dep(`pkg-${String(i).padStart(2, "0")}`, "1.0.0"))
    renderScreen(stopped(many, { offered: false, direct }))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText(`${count} of ${direct} dependencies are not on registry.npmjs.org`)).toBeInTheDocument()
    expect(within(cause).getByRole("button", { name: "Retry" })).toBeInTheDocument()
  })

  it.each([
    ["fewer than half the set", 2, 6],
    ["10 of a large set", 10, 30],
  ])("names the dependencies with Replace with %s missing", (_, count, direct) => {
    const many = Array.from({ length: count }, (_, i) => dep(`pkg-${String(i).padStart(2, "0")}`, "1.0.0"))
    renderScreen(stopped(many, { offered: false, direct }))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText(`${count} dependencies are not on registry.npmjs.org`)).toBeInTheDocument()
    expect(within(cause).getByRole("link", { name: "Replace package.json" })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument()
  })

  it("reads a failure with no record as before", () => {
    renderScreen(analysisIn("failed", { failure: { step: "resolve-project", message: FETCH_404 } }))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText(FETCH_404.replace(/\s+/g, " "))).toBeInTheDocument()
    expect(within(cause).getByRole("button", { name: "Retry" })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Analyse without/ })).not.toBeInTheDocument()
  })

  it("names a pip dependency of a dependency with Replace files", () => {
    // uv's words, captured with uv 0.13.10 against a local simple index.
    const message =
      "resolve: uv pip compile: error: No solution found when resolving dependencies\n  cause: Because there is no version of beta==2.0.0 and all versions of gamma depend on beta==2.0.0, we can conclude that all versions of gamma cannot be used."
    const project = (analysis: Analysis) => ({ id: "ledger-service", name: "ledger-service", ecosystem: "pip", analyses: [analysis] }) as unknown as Project
    const failure = { step: "resolve", message, missing: { dependencies: [dep("beta", "2.0.0", { direct: false, registry: "pypi.org" })], count: 1, direct: 2, offered: false } }
    renderScreen(analysisIn("failed", { projectId: "ledger-service", failure }), { project })
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("A dependency is not on pypi.org")).toBeInTheDocument()
    expect(within(cause).getByText("beta")).toBeInTheDocument()
    expect(within(cause).getByText("2.0.0")).toBeInTheDocument()
    expect(within(cause).getByRole("link", { name: "Replace files" })).toHaveAttribute("href", "/update?from=ledger-service")
    expect(screen.queryByRole("button", { name: /Analyse without/ })).not.toBeInTheDocument()
  })

  it("queues the analysis without the named dependencies and opens Analyse", async () => {
    const { onChanged } = renderScreen(stopped([dep("ghost-pad", "1.0.0", { unknown: true }), dep("xlsx", "0.20.3")]))
    fireEvent.click(screen.getByRole("button", { name: "Analyse without these 2" }))
    await vi.waitFor(() => expect(queueAnalysis).toHaveBeenCalledWith("web-portal", ID, ["ghost-pad", "xlsx"]))
    await vi.waitFor(() => expect(onChanged).toHaveBeenCalledWith(expect.objectContaining({ id: "20261126T150000Z" })))
  })

  it("renders a registry text as text", () => {
    const host = "<img src=x onerror=alert(1)>.example:4873"
    const { container } = renderScreen(stopped([dep("<b>xlsx</b>", "0.20.3", { registry: host })]))
    expect(within(screen.getByRole("alert")).getByText(`A dependency is not on ${host}`)).toBeInTheDocument()
    expect(within(screen.getByRole("alert")).getByText("<b>xlsx</b>")).toBeInTheDocument()
    expect(container.querySelector("img, b")).toBeNull()
  })
})

describe("an npm analysis's signals step", () => {
  it("names the signals step and the steps after it in words", () => {
    events[ID] = ran(ended("validate", "prepare-tools", "resolve-project", "scan-project", "list-candidates", "resolve-candidates", "scan-candidates"))
    renderScreen(analysisIn("running"))
    expect(screen.getByRole("heading", { level: 1, name: "Reading the supply-chain signals" })).toBeInTheDocument()
    cleanup()
    events[ID] = ran(ended("validate", "prepare-tools", "resolve-project", "scan-project", "list-candidates", "resolve-candidates", "scan-candidates", "read-signals"))
    renderScreen(analysisIn("running"))
    expect(screen.getByRole("heading", { level: 1, name: "Ranking the versions" })).toBeInTheDocument()
  })
})

describe("a pip analysis", () => {
  const pipTarget = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
  const pipProject = (analysis: Analysis) => ({ id: "ledger-service", name: "ledger-service", ecosystem: "pip", pipTarget, analyses: [analysis] }) as unknown as Project
  const renderPip = (analysis: Analysis) => renderScreen({ ...analysis, projectId: "ledger-service" }, { project: pipProject })
  const pages = (step: string, done: number, total: number, estimatedRemainingMs?: number): JobEvent => ({
    kind: "progress",
    job: "3",
    storeId: ID,
    data: { step, done, total, ...(estimatedRemainingMs === undefined ? {} : { estimatedRemainingMs }) },
  })
  const failedPip = (step: string, message: string, more: Partial<Analysis> = {}) => analysisIn("failed", { failure: { step, message }, ...more })

  it("titles a pip step in words and counts index pages read", () => {
    events[ID] = ran([...ended("validate", "prepare-tools"), pages("check-pins", 212, 486)])
    renderPip(analysisIn("running"))
    expect(screen.getByRole("heading", { level: 1, name: "Checking a wheel for each pin" })).toBeInTheDocument()
    expect(counted("212 of 486 index pages read")).toBeInTheDocument()
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "44")
  })

  it("names each pip step in words", () => {
    const words = ["Reading the requirements files", "Preparing uv and the CVE database", "Checking a wheel for each pin", "Resolving the set", "Choosing a wheel per package", "Scanning for known CVEs"]
    const order = ["validate", "prepare-tools", "check-pins", "resolve", "choose-wheels", "scan"]
    for (const [i, title] of words.entries()) {
      cleanup()
      events[ID] = ran(ended(...order.slice(0, i)))
      renderPip(analysisIn("running"))
      expect(screen.getByRole("heading", { level: 1, name: title })).toBeInTheDocument()
    }
  })

  it("names pip's ranking steps in run order", () => {
    const before = ["validate", "prepare-tools", "check-pins", "resolve", "choose-wheels", "scan"]
    const order = ["list-candidates", "resolve-candidates", "scan-candidates", "rank", "resolve-proposal", "read-signals"]
    const words = ["Listing newer versions", "Trying newer versions", "Scanning the newer versions", "Ranking the versions", "Resolving the proposal as one set", "Reading the supply-chain signals"]
    for (const [i, title] of words.entries()) {
      cleanup()
      events[ID] = ran(ended(...before, ...order.slice(0, i)))
      renderPip(analysisIn("running"))
      expect(screen.getByRole("heading", { level: 1, name: title })).toBeInTheDocument()
    }
  })

  it("reads the signals after the scan of an add, which ranks nothing", () => {
    events[ID] = ran(ended("validate", "prepare-tools", "check-pins", "resolve", "choose-wheels", "scan"))
    renderPip(analysisIn("running", { add: { alone: true } } as Partial<Analysis>))
    expect(screen.getByRole("heading", { level: 1, name: "Reading the supply-chain signals" })).toBeInTheDocument()
  })

  it("counts the newer versions tried on a pip analysis", () => {
    events[ID] = ran([...ended("validate", "prepare-tools", "check-pins", "resolve", "choose-wheels", "scan", "list-candidates"), pages("resolve-candidates", 212, 486, 300_000)])
    renderPip(analysisIn("running"))
    expect(screen.getByRole("heading", { level: 1, name: "Trying newer versions" })).toBeInTheDocument()
    expect(counted("212 of 486 newer versions tried")).toBeInTheDocument()
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "44")
    expect(screen.queryByText(/left$/)).toBeNull()
  })

  it("takes the latest step reported when the ranking skips its steps", () => {
    events[ID] = ran([...ended("validate", "prepare-tools", "check-pins", "resolve", "choose-wheels", "scan"), pages("resolve-candidates", 212, 486), pages("read-signals", 3, 40)])
    renderPip(analysisIn("running"))
    expect(screen.getByRole("heading", { level: 1, name: "Reading the supply-chain signals" })).toBeInTheDocument()
  })

  it("gives no time left for pip", () => {
    events[ID] = ran([...ended("validate", "prepare-tools", "check-pins", "resolve"), pages("choose-wheels", 40, 120, 300_000)])
    renderPip(analysisIn("running"))
    expect(screen.getByRole("heading", { level: 1, name: "Choosing a wheel per package" })).toBeInTheDocument()
    expect(screen.queryByText(/left$/)).toBeNull()
    expect(screen.queryByText("Estimating time left")).toBeNull()
  })

  it("lists the requirements problems with Replace files", () => {
    renderPip(failedPip("validate", "2 problems in the requirements files: requirements.txt line 3: Django>=4.2: not pinned with ==; constraints.txt: not valid UTF-8"))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("2 problems in the requirements files")).toBeInTheDocument()
    expect(within(cause).getByText("requirements.txt line 3: Django>=4.2")).toBeInTheDocument()
    expect(within(cause).getByText("not pinned with ==")).toBeInTheDocument()
    expect(within(cause).getByText("constraints.txt")).toBeInTheDocument()
    expect(within(cause).getByText("not valid UTF-8")).toBeInTheDocument()
    expect(within(cause).getByRole("link", { name: "Replace files" })).toHaveAttribute("href", "/update?from=ledger-service")
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull()
    expect(counted("Your requirements files are kept.")).toBeInTheDocument()
  })

  it("names a package with no wheel with Replace files", () => {
    const pipResult = {
      target: pipTarget, files: ["requirements.txt"], packages: [], warnings: [],
      blocking: [{ name: "psycopg2", version: "2.9.10", kind: "source-only", detail: "source distribution only", pinnedAt: [{ file: "requirements.txt", line: 4 }] }],
    } as unknown as Analysis["pipResult"]
    renderPip(failedPip("resolve", "uv pip compile: exit status 1; pinned by requirements.txt", { pipResult }))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("A package has no wheel for the target")).toBeInTheDocument()
    expect(within(cause).getByText("psycopg2")).toBeInTheDocument()
    expect(within(cause).getByText("2.9.10")).toBeInTheDocument()
    expect(within(cause).getByText(/psycopg2 publishes a source distribution only\./)).toBeInTheDocument()
    expect(within(cause).getByRole("link", { name: "Replace files" })).toHaveAttribute("href", "/update?from=ledger-service")
  })

  it("names the Python a blocked package's wheels need", () => {
    const pipResult = {
      target: pipTarget, files: ["requirements.txt"], packages: [], warnings: [],
      blocking: [{ name: "soupsieve", version: "3.0.2", kind: "requires-python", detail: "wheels that need Python >=3.11.5, and the target runs 3.11.2", requiresPython: ">=3.11.5", lowestPython: "3.11.5" }],
    } as unknown as Analysis["pipResult"]
    renderPip(failedPip("resolve", "uv pip compile: exit status 1; pinned by requirements.txt", { pipResult }))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText(/soupsieve needs Python >=3\.11\.5, the target runs 3\.11\.2\./)).toBeInTheDocument()
    expect(cause.textContent).not.toMatch(/other platforms/)
  })

  it("says no answer from the index with Retry", () => {
    renderPip(failedPip("check-pins", 'Get "https://pypi.org/pypi/django/5.1.4/json": dial tcp: lookup pypi.org: no such host'))
    const cause = screen.getByRole("alert")
    expect(within(cause).getByText("No answer from pypi.org")).toBeInTheDocument()
    expect(within(cause).getByText(/while checking a wheel for each pin\. Your requirements files passed their checks/)).toBeInTheDocument()
    expect(within(cause).getByRole("button", { name: "Retry" })).toBeInTheDocument()
  })

  it("offers Replace files and Start again after a cancel", () => {
    renderPip(analysisIn("cancelled"))
    expect(screen.getByRole("link", { name: "Replace files" })).toHaveAttribute("href", "/update?from=ledger-service")
    expect(screen.getByRole("button", { name: "Start again" })).toBeInTheDocument()
  })
})

describe("analysisCause", () => {
  it.each([
    [
      "a pinned version not on npm",
      { step: "resolve-project", message: "resolve project: pnpm install: ERR_PNPM_NO_MATCHING_VERSION No matching version found for left-pad@99.0.0: exit status 1" },
      { title: "A pinned version is not on npm", count: "1 package", items: [{ name: "left-pad", value: "99.0.0" }], action: "replace" },
    ],
    [
      "a refused connection",
      { step: "resolve-candidates", message: "resolve candidates: pnpm install: request to http://10.0.0.1:4873/react failed, reason: connect ECONNREFUSED 10.0.0.1:4873" },
      { title: "No answer from 10.0.0.1", action: "retry" },
    ],
    [
      "a timeout that names no host",
      { step: "resolve-project", message: "resolve project: pnpm install: ERR_SOCKET_TIMEOUT Socket timeout" },
      { title: "No answer from the registry", action: "retry" },
    ],
    [
      "the vulnerability database",
      { step: "scan-project", message: "scan project: trivy: exit status 1: database download failed: dial tcp: lookup ghcr.io: no such host" },
      { title: "The vulnerability database did not download", action: "retry" },
    ],
  ])("reads %s", (_, failure, expected) => {
    expect(analysisCause({ state: "failed", failure })).toMatchObject(expected)
  })

  it("asks to start again after a cancel or an interruption", () => {
    expect(analysisCause({ state: "cancelled" }).action).toBe("start-again")
    expect(analysisCause({ state: "interrupted" }).action).toBe("start-again")
  })
})

describe("the Analyse step bar on an earlier crossing", () => {
  it("follows the crossing on screen, not a later cancelled analysis", () => {
    const shown = analysisIn("done", { createdAt: "2026-11-26T14:05:00Z" })
    const later = analysisIn("cancelled", { id: "20261126T150000Z", createdAt: "2026-11-26T15:00:00Z" })
    render(
      <QueryClientProvider client={new QueryClient()}>
        <AnalysisScreen projectId="web-portal" project={{ ...projectWith(shown), analyses: [shown, later] } as Project} analysis={shown} onChanged={vi.fn()} onNavigateStep={vi.fn()} />
      </QueryClientProvider>,
    )
    expect(within(screen.getByRole("navigation", { name: "Session steps" })).queryByText(", cancelled")).toBeNull()
  })
})
