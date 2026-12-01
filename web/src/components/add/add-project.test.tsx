import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { Lookup } from "@/api/adds"

import { AddCheck } from "./add-check"

const navigate = vi.fn()

vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => navigate,
  Link: ({ to, search, children, ...rest }: { to: string; search?: Record<string, string>; children: ReactNode }) => (
    <a href={search ? `${to}?${new URLSearchParams(search)}` : to} {...rest}>
      {children}
    </a>
  ),
}))

// Paris sits east of UTC, so a crossing just before midnight in UTC falls on the next local day.
vi.hoisted(() => {
  ;(globalThis as unknown as { process: { env: Record<string, string> } }).process.env.TZ = "Europe/Paris"
})

const target = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "10.34.5" }
const pipTarget = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
const instance = { brand: { name: "sealift", online: "Online", offline: "Offline", reviewWord: "PR", logo: false }, policy: { target, pipTarget } }

// web-portal holds 150 direct dependencies, react and react-dom 18.3.1 among them.
const held = [
  { name: "react", current: "18.3.1" },
  { name: "react-dom", current: "18.3.1" },
  ...Array.from({ length: 148 }, (_, i) => ({ name: `dep-${i}`, current: "1.0.0" })),
]
const done = (projectId: string, createdAt: string, more: object) => ({ id: createdAt.replace(/[-:]/g, "").slice(0, 15) + "Z", projectId, state: "done", createdAt, ...more })
const webPortal = { id: "web-portal", name: "web-portal", ecosystem: "npm", target, analyses: [done("web-portal", "2026-11-26T09:00:00Z", { result: { dependencies: held } })], exports: [] }
const dataPipeline = {
  id: "data-pipeline",
  name: "data-pipeline",
  ecosystem: "pip",
  pipTarget,
  analyses: [done("data-pipeline", "2026-11-24T09:00:00Z", { pipResult: { files: ["requirements.txt"], packages: Array.from({ length: 48 }, (_, i) => ({ name: `p${i}`, version: "1.0" })) } })],
  exports: [],
}
const billing = { id: "billing-api", name: "billing-api", ecosystem: "npm", target, analyses: [done("billing-api", "2026-11-25T09:00:00Z", { result: { dependencies: held.slice(0, 85) } })], exports: [] }
const never = { id: "never-crossed", name: "never-crossed", ecosystem: "npm", target, analyses: [], exports: [] }
const PROJECTS = [never, dataPipeline, webPortal, billing]
const summary = ({ analyses, ...project }: (typeof PROJECTS)[number]) => ({ ...project, ...(analyses[0] ? { lastAnalysis: analyses[0] } : {}) })

const found = (name: string, extra: Partial<Lookup> = {}): Lookup => ({
  name,
  ecosystem: "npm",
  state: "found",
  version: "1.0.0",
  accepted: "1.0.0",
  published: "2026-10-14T09:00:00Z",
  majors: ["1.0.0"],
  publisher: { state: "named", name: "someone" },
  licence: { state: "stated", expression: "MIT" },
  ...extra,
})
const tree = (more: Partial<NonNullable<Lookup["tree"]>> = {}) => ({ total: 1, hidden: [], cves: [], cveDatabase: "2026-11-30T23:30:00Z", peers: [], missing: [], ...more })
const REACT = { peer: "react", range: "^19.0.0", projectVersion: "18.3.1", needed: "19.2.0", moves: [{ name: "react", version: "19.2.0" }, { name: "react-dom", version: "19.2.0" }] }
const THREE = { peer: "three", range: ">=0.159", version: "0.180.0", askedBy: ["@react-three/fiber"] }
const hidden = (n: number, via: string) => Array.from({ length: n }, (_, i) => ({ name: `${via.split("/")[1]}-dep-${i}`, version: `2.${i}.0`, via, published: "2026-09-01T09:00:00Z", publisher: { state: "named" as const, name: "pmndrs" }, cves: [] }))

// fiber's newest needs react 19; the release before it takes the project's 18 and asks for three, which the project lacks.
function registry(body: { name: string; version?: string }): Lookup {
  if (body.name === "@react-three/fiber") {
    if (body.version === "8.18.0") return found(body.name, { version: "8.18.0", tree: tree({ missing: [THREE] }) })
    return found(body.name, { version: "9.4.0", tree: tree({ peers: [{ ...REACT, dependency: body.name, version: "9.4.0", accepting: "8.18.0" }], missing: [THREE] }) })
  }
  if (body.name === "@react-three/drei") return found(body.name, { version: "9.122.0", tree: tree({ total: 30, hidden: hidden(22, body.name) }) })
  if (body.name === "three") return found(body.name, { version: body.version ?? "0.180.0", tree: tree() })
  return found(body.name, { tree: tree() })
}

const fetchSpy = vi.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } })

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] })
  vi.setSystemTime(new Date("2026-12-01T12:00:00Z"))
  navigate.mockReset()
  fetchSpy.mockReset()
  fetchSpy.mockImplementation(async (input, init) => {
    const url = String(input)
    const method = init?.method ?? "GET"
    if (method === "GET" && url === "/api/settings") return json({ target, minReleaseAgeDays: 7, resolveParallelism: 8, downloadParallelism: 8 })
    if (method === "GET" && url === "/api/instance") return json(instance)
    if (method === "GET" && url === "/api/projects") return json(PROJECTS.map(summary))
    const project = PROJECTS.find((p) => url === `/api/projects/${p.id}`)
    if (method === "GET" && project) return json(project)
    if (method === "POST" && url === "/api/lookups") return json(registry(JSON.parse(String(init?.body))))
    if (method === "POST" && url === "/api/adds") {
      return json({ project: webPortal, analysis: { id: "20261201T120000Z", projectId: "web-portal", state: "queued", createdAt: "2026-12-01T12:00:00Z" } }, 201)
    }
    throw new Error(`unexpected request ${method} ${url}`)
  })
  vi.stubGlobal("fetch", fetchSpy)
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

function withClient(ui: ReactNode) {
  return render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>)
}

const lookups = () => fetchSpy.mock.calls.filter(([url, init]) => String(url) === "/api/lookups" && init?.method === "POST").map(([, init]) => JSON.parse(String(init?.body)))
const field = () => screen.getByRole("textbox", { name: "Package names" })
const analyse = () => screen.getByRole("button", { name: /^Analyse/ })

async function type(names: string) {
  fireEvent.change(field(), { target: { value: names } })
  await act(async () => {
    fireEvent.keyDown(field(), { key: "Enter" })
  })
}

async function pick(name: string) {
  fireEvent.click(screen.getByRole("button", { name: "Add to a project" }))
  fireEvent.click(await screen.findByRole("button", { name: new RegExp(`^${name}(npm|pip)`) }))
  await screen.findByRole("heading", { name })
}

describe("Add, to a project", () => {
  it("offers Add only and Add to a project with Add only chosen", async () => {
    withClient(<AddCheck />)
    const choice = screen.getByRole("group", { name: "Add to" })
    expect(within(choice).getByRole("button", { name: "Add only" })).toHaveAttribute("aria-pressed", "true")
    expect(within(choice).getByRole("button", { name: "Add to a project" })).toHaveAttribute("aria-pressed", "false")
    expect(field()).toBeEnabled()
    expect(lookups()).toEqual([])
  })

  it("lists every npm and pip project latest crossing first in a scrolling block", async () => {
    withClient(<AddCheck />)
    fireEvent.click(screen.getByRole("button", { name: "Add to a project" }))
    const list = await screen.findByRole("list", { name: "Projects" })
    const items = within(list).getAllByRole("listitem")
    expect(items.map((item) => item.textContent)).toEqual([
      "web-portalnpm150 packageslast crossing 26 Nov",
      "billing-apinpm85 packageslast crossing 25 Nov",
      "data-pipelinepip48 packageslast crossing 24 Nov",
      "never-crossednpmNo crossing yet",
    ])
    expect(screen.getByText("4", { selector: ".figure" }).parentElement).toHaveTextContent("4 projects · latest crossing first")
    expect(list.closest("[data-scroll]")).toHaveClass("overflow-y-auto")
  })

  it("keeps the names field waiting until a project is chosen", async () => {
    withClient(<AddCheck />)
    fireEvent.click(screen.getByRole("button", { name: "Add to a project" }))
    await screen.findByRole("list", { name: "Projects" })
    expect(field()).toBeDisabled()
    expect(analyse()).toHaveAttribute("aria-disabled", "true")
    expect(analyse()).toHaveAccessibleDescription("Choose a project first")
    fireEvent.click(screen.getByRole("button", { name: /^web-portal(npm|pip)/ }))
    await screen.findByRole("heading", { name: "web-portal" })
    expect(field()).toBeEnabled()
    expect(screen.queryByRole("list", { name: "Projects" })).not.toBeInTheDocument()
    expect(navigate).toHaveBeenCalledWith({ to: "/add", search: { project: "web-portal" }, replace: true })
  })

  it("moves focus to the names field once a project is chosen", async () => {
    withClient(<AddCheck />)
    fireEvent.click(screen.getByRole("button", { name: "Add to a project" }))
    const project = await screen.findByRole("button", { name: /^web-portal(npm|pip)/ })
    project.focus()
    fireEvent.click(project)
    await screen.findByRole("heading", { name: "web-portal" })
    await waitFor(() => expect(field()).toHaveFocus())
  })

  it("takes the project's ecosystem", async () => {
    withClient(<AddCheck />)
    await pick("data-pipeline")
    expect(screen.queryByRole("group", { name: "Ecosystem" })).not.toBeInTheDocument()
    await type("requests")
    await waitFor(() => expect(lookups()).toEqual([{ ecosystem: "pip", project: "data-pipeline", name: "requests" }]))
  })

  it("titles the page with the project and its latest crossing's files, date and target", async () => {
    withClient(<AddCheck project="web-portal" />)
    await screen.findByRole("heading", { name: "web-portal" })
    expect(screen.getByText(/^150/).parentElement).toHaveTextContent("150 packages · package.json of 26 Nov · Node 22.17.1 · linux x64")
    expect(screen.getByText("Compliant")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Replace" })).toHaveAttribute("href", "/update?from=web-portal")
    await type("zod")
    await waitFor(() => expect(lookups()).toEqual([{ ecosystem: "npm", project: "web-portal", name: "zod" }]))
  })

  it("states the conflict before the table with the project's version preselected and the other choice's consequence", async () => {
    withClient(<AddCheck project="web-portal" />)
    await screen.findByRole("heading", { name: "web-portal" })
    await type("@react-three/fiber")
    const block = await screen.findByRole("group", { name: "Conflict with react 18.3.1" })
    expect(block).toHaveTextContent("The newest @react-three/fiber 9.4.0 needs react 19.2.0.")
    expect(within(block).getByRole("button", { name: "react 18.3.1" })).toHaveAttribute("aria-pressed", "true")
    expect(within(block).getByRole("button", { name: "react 19.2.0" })).toHaveAttribute("aria-pressed", "false")
    expect(block).toHaveTextContent("The other choice is a major jump for react and react-dom.")
    expect(block).not.toHaveTextContent("The other choice takes")
    expect(block.compareDocumentPosition(screen.getByRole("table")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    await waitFor(() => expect(lookups()).toContainEqual({ ecosystem: "npm", project: "web-portal", name: "@react-three/fiber", version: "8.18.0" }))
    expect(await within(screen.getByRole("table")).findByText("8.18.0")).toBeInTheDocument()
  })

  it("sends the moves when the peer version is taken", async () => {
    withClient(<AddCheck project="web-portal" />)
    await screen.findByRole("heading", { name: "web-portal" })
    await type("@react-three/fiber three")
    const block = await screen.findByRole("group", { name: "Conflict with react 18.3.1" })
    await within(screen.getByRole("table")).findByText("8.18.0")
    fireEvent.click(within(block).getByRole("button", { name: "react 19.2.0" }))
    expect(within(block).getByRole("button", { name: "react 19.2.0" })).toHaveAttribute("aria-pressed", "true")
    expect(block).toHaveTextContent("The other choice takes @react-three/fiber 8.18.0.")
    await within(screen.getByRole("table")).findByText("9.4.0")
    await waitFor(() => expect(analyse()).not.toHaveAttribute("aria-disabled"))
    await act(async () => {
      fireEvent.click(analyse())
    })
    const sent = fetchSpy.mock.calls.find(([url, init]) => String(url) === "/api/adds" && init?.method === "POST")
    expect(JSON.parse(String(sent?.[1]?.body))).toEqual({
      ecosystem: "npm",
      project: "web-portal",
      packages: [
        { name: "@react-three/fiber", version: "9.4.0" },
        { name: "three", version: "0.180.0" },
      ],
      moves: [
        { name: "react", version: "19.2.0" },
        { name: "react-dom", version: "19.2.0" },
      ],
    })
  })

  it("shows a missing peer as an amber row and adds it on Add", async () => {
    withClient(<AddCheck project="web-portal" />)
    await screen.findByRole("heading", { name: "web-portal" })
    await type("@react-three/fiber")
    const add = await screen.findByRole("button", { name: "Add three" })
    const row = add.closest("tr") as HTMLElement
    expect(row).toHaveAttribute("data-tone", "warn")
    expect(row).toHaveTextContent("three")
    expect(row).toHaveTextContent("0.180.0")
    expect(row).toHaveTextContent("Peer dependency of @react-three/fiber; web-portal has none.")
    fireEvent.click(add)
    await waitFor(() => expect(lookups()).toContainEqual({ ecosystem: "npm", project: "web-portal", name: "three", version: "0.180.0" }))
    await waitFor(() => expect(screen.queryByRole("button", { name: "Add three" })).not.toBeInTheDocument())
    expect(screen.getByRole("button", { name: "Remove three" })).toBeInTheDocument()
  })

  it("opens the hidden dependencies under their package and removes them with it", async () => {
    withClient(<AddCheck project="web-portal" />)
    await screen.findByRole("heading", { name: "web-portal" })
    await type("@react-three/drei zod")
    const pulls = await screen.findByRole("button", { name: "22 hidden dependencies of @react-three/drei" })
    expect(screen.getByText("· 22 hidden dependencies")).toBeInTheDocument()
    expect(pulls).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(pulls)
    expect(pulls).toHaveAttribute("aria-expanded", "true")
    const rows = screen.getAllByRole("row")
    const drei = rows.findIndex((r) => within(r).queryByText("@react-three/drei"))
    expect(rows[drei + 1]).toHaveTextContent("drei-dep-0")
    expect(rows[drei + 22]).toHaveTextContent("drei-dep-21")
    expect(rows[drei + 1]).toHaveTextContent("2.0.0")
    expect(rows[drei + 1]).toHaveTextContent("pmndrs")
    fireEvent.click(screen.getByRole("button", { name: "Remove @react-three/drei" }))
    expect(screen.queryByText("drei-dep-0")).not.toBeInTheDocument()
    expect(screen.queryByText(/hidden dependencies/)).not.toBeInTheDocument()
  })

  it("keeps Analyse disabled while a missing peer waits", async () => {
    withClient(<AddCheck project="web-portal" />)
    await screen.findByRole("heading", { name: "web-portal" })
    await type("@react-three/fiber")
    await screen.findByRole("button", { name: "Add three" })
    await waitFor(() => expect(analyse()).toHaveAccessibleDescription("1 peer dependency to add first"))
    expect(analyse()).toHaveAttribute("aria-disabled", "true")
    fireEvent.click(screen.getByRole("button", { name: "Add three" }))
    await waitFor(() => expect(analyse()).not.toHaveAttribute("aria-disabled"))
  })
})
