import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen } from "@testing-library/react"
import { createMemoryHistory, createRootRoute, createRoute, createRouter, Outlet, RouterProvider } from "@tanstack/react-router"
import { describe, expect, it, vi } from "vitest"

import { getInstance, type Instance } from "@/api/settings"
import { WhenReady } from "@/components/preparing-screen"

import { ProblemNotice } from "./problem-notice"

vi.mock("@/api/settings", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/api/settings")>()), getInstance: vi.fn() }))

describe("problem notice", () => {
  it("names the status and the log when the response carried no problem", () => {
    render(<ProblemNotice status={500} problem={null} />)
    expect(screen.getByText("Request failed with HTTP 500")).toBeInTheDocument()
    expect(screen.getByText(/no detail reached the browser/)).toBeInTheDocument()
  })

  it("keeps the server's title and detail when there is one", () => {
    render(<ProblemNotice status={500} problem={{ type: "about:blank", title: "update trivy db", status: 500, detail: "operation not permitted" }} />)
    expect(screen.getByText("update trivy db")).toBeInTheDocument()
    expect(screen.getByText("operation not permitted")).toBeInTheDocument()
  })

  it("leads to Home, where the tools show their progress, when they are not ready", async () => {
    // The page opened on a ready answer; the instance prepares its tools again since then.
    const trivy = (state: "ready" | "preparing") => ({ ready: state === "ready", preparing: [{ name: "trivy", version: "0.76.2", state }] }) as Instance
    vi.mocked(getInstance).mockResolvedValueOnce(trivy("ready")).mockResolvedValue(trivy("preparing"))
    const problem = { type: "tools-missing", title: "tools not ready", status: 409 }
    const root = createRootRoute({
      component: () => (
        <WhenReady>
          <Outlet />
        </WhenReady>
      ),
    })
    const home = createRoute({ getParentRoute: () => root, path: "/", component: () => <p>Home</p> })
    const page = createRoute({ getParentRoute: () => root, path: "/review", component: () => <ProblemNotice status={409} problem={problem} /> })
    const router = createRouter({ routeTree: root.addChildren([home, page]), history: createMemoryHistory({ initialEntries: ["/review"] }) })
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <RouterProvider router={router} />
      </QueryClientProvider>,
    )
    await screen.findByText("tools not ready")
    expect(screen.queryByText("Open setup")).not.toBeInTheDocument()
    const link = screen.getByRole("link", { name: "Follow their preparation on Home" })
    expect(link).toHaveAttribute("href", "/")

    fireEvent.click(link)
    expect(await screen.findByRole("heading", { name: "Preparing this instance" })).toBeInTheDocument()
    expect(screen.getByRole("heading", { name: "Trivy" })).toBeInTheDocument()
  })
})
