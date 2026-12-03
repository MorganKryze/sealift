import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { checkReview, getAnalysisLog, getProject, listProjects, queueAnalysis, type Analysis, type Project } from "@/api/projects"
import { getInstance, type Instance } from "@/api/settings"
import { initialAnalysisEventsState } from "@/lib/analysisEvents"
import type { PipAnalysisResult } from "@/lib/pipReview"
import { routeTree } from "@/routeTree.gen"

vi.mock("@/api/settings", async () => {
  const actual = await vi.importActual<typeof import("@/api/settings")>("@/api/settings")
  return { ...actual, getInstance: vi.fn() }
})
vi.mock("@/api/projects", async () => {
  const actual = await vi.importActual<typeof import("@/api/projects")>("@/api/projects")
  return { ...actual, getProject: vi.fn(), queueAnalysis: vi.fn(), getAnalysisLog: vi.fn(), listProjects: vi.fn(), checkReview: vi.fn() }
})
vi.mock("@/hooks/use-job-events", () => ({ useJobEvents: () => initialAnalysisEventsState }))

const INSTANCE = {
  ephemeral: false,
  ready: true,
  preparing: [],
  brand: { name: "sealift", online: "Online", offline: "Offline", reviewWord: "PR", logo: false },
  policy: { review: { proposeOtherMajors: false, majorJump: "reason", cveWithoutFix: "refuse", yanked: "reason" } },
} as unknown as Instance
const RETRIED = "20261202T110000Z"
const QUEUED = "20261202T120000Z"
// pnpm's words, captured on pnpm 10.34.5 against registry.npmjs.org.
const NO_VERSION =
  "resolve project: pnpm install:  ERR_PNPM_NO_MATCHING_VERSION  No matching version found for xlsx@0.20.3 while fetching it from https://registry.npmjs.org/: exit status 1"

const at = (id: string, more: Partial<Analysis>) => ({ id, projectId: "web-portal", state: "done", createdAt: "2026-12-02T11:00:00Z", ...more }) as Analysis

// The retried analysis stays the latest the server lists, so only the address can open the queued one.
const npmProject = {
  id: "web-portal",
  name: "web-portal",
  ecosystem: "npm",
  analyses: [
    at(QUEUED, { state: "queued", createdAt: "2026-12-02T09:00:00Z" }),
    at(RETRIED, {
      state: "failed",
      failure: { step: "resolve-project", message: NO_VERSION, missing: { dependencies: [{ name: "xlsx", version: "0.20.3", registry: "registry.npmjs.org", direct: true }], count: 1, direct: 24, offered: true } },
    }),
  ],
} as unknown as Project

const pipResult = {
  target: { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" },
  files: ["requirements.txt"],
  packages: [],
  blocking: [{ name: "redis", version: "9.9.9", kind: "missing", detail: "", registry: "pypi.org", pinnedAt: [{ file: "requirements.txt", line: 8 }] }],
  warnings: [],
  missing: { dependencies: [{ name: "redis", version: "9.9.9", registry: "pypi.org", direct: true }], count: 1, direct: 7, offered: true },
} as unknown as PipAnalysisResult
const pipProject = {
  id: "web-portal",
  name: "web-portal",
  ecosystem: "pip",
  analyses: [at(QUEUED, { state: "queued", createdAt: "2026-12-02T09:00:00Z" }), at(RETRIED, { uvVersion: "0.13.7", pipResult })],
} as unknown as Project

async function openCrossing(project: Project) {
  vi.mocked(getProject).mockResolvedValue(project)
  const router = createRouter({ routeTree, history: createMemoryHistory({ initialEntries: [`/crossings/web-portal?analysis=${RETRIED}`] }) })
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  return router
}

beforeEach(() => {
  vi.mocked(getInstance).mockReset().mockResolvedValue(INSTANCE)
  vi.mocked(getProject).mockReset()
  vi.mocked(queueAnalysis).mockReset().mockResolvedValue({ id: QUEUED } as Analysis)
  vi.mocked(getAnalysisLog).mockReset().mockResolvedValue("")
  vi.mocked(listProjects).mockReset().mockResolvedValue([])
  vi.mocked(checkReview).mockReset().mockReturnValue(new Promise(() => {}))
})

describe("Analyse without, on the crossing's address", () => {
  it("opens the analysis it queued from a stopped npm analysis", async () => {
    const router = await openCrossing(npmProject)
    const cause = await screen.findByRole("alert")
    fireEvent.click(within(cause).getByRole("button", { name: "Analyse without xlsx" }))
    await waitFor(() => expect(queueAnalysis).toHaveBeenCalledWith("web-portal", RETRIED, ["xlsx"]))
    await waitFor(() => expect(router.state.location.search).toEqual({ analysis: QUEUED }))
  })

  it("opens the analysis it queued from the pip Review", async () => {
    const router = await openCrossing(pipProject)
    const block = await screen.findByRole("region", { name: "1 package not on pypi.org" })
    fireEvent.click(within(block).getByRole("button", { name: "Analyse without redis" }))
    await waitFor(() => expect(queueAnalysis).toHaveBeenCalledWith("web-portal", RETRIED, ["redis"]))
    await waitFor(() => expect(router.state.location.search).toEqual({ analysis: QUEUED }))
  })
})
