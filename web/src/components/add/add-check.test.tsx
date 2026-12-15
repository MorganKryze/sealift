import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { Lookup } from "@/api/adds"
import { onlineCrumbs } from "@/lib/places"

import { AddCheck } from "./add-check"
import { AddConflict } from "./add-conflict"

const navigate = vi.fn()

vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => navigate,
  Link: ({ to, children, ...rest }: { to: string; children: ReactNode }) => (
    <a href={to} {...rest}>
      {children}
    </a>
  ),
}))

// Paris sits east of UTC, so a release just before midnight in UTC falls on the next local day.
vi.hoisted(() => {
  ;(globalThis as unknown as { process: { env: Record<string, string> } }).process.env.TZ = "Europe/Paris"
})

const target = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "10.34.5" }
const pipTarget = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
const instance = { brand: { name: "sealift", online: "Online", offline: "Offline", reviewWord: "PR", logo: false }, policy: { target, pipTarget } }

const found = (name: string, extra: Partial<Lookup> = {}): Lookup => ({
  name,
  ecosystem: "npm",
  state: "found",
  version: "4.1.12",
  accepted: "4.1.12",
  published: "2026-10-14T09:00:00Z",
  majors: ["4.1.12"],
  publisher: { state: "named", name: "colinhacks" },
  licence: { state: "stated", expression: "MIT" },
  tree: { total: 1, hidden: [], cves: [], cveDatabase: "2026-11-30T23:30:00Z", peers: [], missing: [] },
  ...extra,
})

type Answer = (body: { name: string; version?: string; ecosystem: string }) => Lookup | Promise<Lookup>
let answer: Answer
const fetchSpy = vi.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } })

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] })
  vi.setSystemTime(new Date("2026-12-01T12:00:00Z"))
  navigate.mockReset()
  answer = (body) => found(body.name, body.version ? { version: body.version } : {})
  fetchSpy.mockReset()
  fetchSpy.mockImplementation(async (input, init) => {
    const url = String(input)
    const method = init?.method ?? "GET"
    if (method === "GET" && url === "/api/settings") return json({ target, minReleaseAgeDays: 7, resolveParallelism: 8, downloadParallelism: 8 })
    if (method === "GET" && url === "/api/instance") return json(instance)
    if (method === "POST" && url === "/api/lookups") return json(await answer(JSON.parse(String(init?.body))))
    if (method === "POST" && url === "/api/adds") {
      return json({ project: { id: "zod-1a2b3c", name: "zod", ecosystem: "npm", analyses: [], exports: [] }, analysis: { id: "20261201T120000Z", projectId: "zod-1a2b3c", state: "queued", createdAt: "2026-12-01T12:00:00Z" } }, 201)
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
function type(text: string) {
  fireEvent.change(field(), { target: { value: text } })
  fireEvent.keyDown(field(), { key: "Enter" })
}
const rowOf = (name: string) => screen.getByRole("row", { name: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`) })

describe("Add, the Check step", () => {
  it("opens on the four steps and sends no lookup before a name", async () => {
    withClient(<AddCheck />)
    const steps = screen.getByRole("navigation", { name: "Session steps" })
    expect(within(steps).getAllByText(/^(Check|Analyse|Review|Seal)$/).map((el) => el.textContent)).toEqual(["Check", "Analyse", "Review", "Seal"])
    expect(screen.getByRole("heading", { level: 1, name: "Add packages" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Add" })).toBeDisabled()
    expect(screen.getByText("Add a package first")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Analyse" })).toHaveAttribute("aria-disabled", "true")
    await screen.findByText("22.17.1")
    expect(lookups()).toEqual([])
  })

  it("holds one ecosystem and disables the choice with its reason while a row exists", async () => {
    withClient(<AddCheck />)
    expect(screen.getByRole("button", { name: "npm" })).toHaveAttribute("aria-pressed", "true")
    type("zod")
    await screen.findByText("colinhacks")
    const pip = screen.getByRole("button", { name: "pip" })
    expect(pip).toBeDisabled()
    const reason = screen.getByText("Remove every package to switch")
    expect(pip).toHaveAttribute("aria-describedby", reason.id)
    fireEvent.click(screen.getByRole("button", { name: "Remove zod" }))
    expect(pip).toBeEnabled()
    fireEvent.click(pip)
    type("requests==2.32.5")
    await waitFor(() => expect(lookups().at(-1)).toEqual({ ecosystem: "pip", name: "requests", version: "2.32.5" }))
  })

  it("shows the deployment's target for the ecosystem", async () => {
    withClient(<AddCheck />)
    expect((await screen.findByText("22.17.1")).closest("p")).toHaveTextContent("Node 22.17.1 · linux x64")
    fireEvent.click(screen.getByRole("button", { name: "pip" }))
    expect((await screen.findByText("3.11.2")).closest("p")).toHaveTextContent("Python 3.11.2 · linux x86_64 · glibc 2.28")
  })

  it("shows Looking up on a row until its answer arrives", async () => {
    let release: (lookup: Lookup) => void = () => {}
    answer = () => new Promise((done) => (release = done))
    withClient(<AddCheck />)
    type("zod")
    expect(within(rowOf("zod")).getByText("Looking up")).toBeInTheDocument()
    expect(screen.getByText("Looking up 1 package", { selector: "span" })).toBeInTheDocument()
    await act(async () => release(found("zod")))
    await waitFor(() => expect(within(rowOf("zod")).queryByText("Looking up")).toBeNull())
    expect(within(rowOf("zod")).getByText("colinhacks")).toBeInTheDocument()
  })

  it("shows each fact in its column under a legend with the totals and the database's date", async () => {
    answer = (body) =>
      body.name === "date-fns"
        ? found("date-fns", { version: "4.1.0", published: "2024-09-17T10:00:00Z", publisher: { state: "named", name: "kossnocorp" } })
        : found(body.name, { published: "2026-11-30T23:30:00Z" })
    withClient(<AddCheck />)
    type("zod date-fns")
    await screen.findByText("kossnocorp")
    const headers = screen.getAllByRole("columnheader").map((h) => h.textContent)
    expect(headers.slice(0, 5)).toEqual(["Package", "Version", "Released", "Publisher", "Licence"])
    expect(screen.getByRole("columnheader", { name: /^2 packages/ })).toBeInTheDocument()
    expect(screen.getByText("CVE lists updated today, 00:30")).toBeInTheDocument()
    const zod = within(rowOf("zod")).getAllByRole("cell").map((c) => c.textContent)
    expect(zod.slice(0, 5)).toEqual(["zod", "4.1.12", "1 Dec", "colinhacks", "MIT"])
    expect(within(rowOf("date-fns")).getByText("17 Sept 2024")).toBeInTheDocument()
  })

  it("folds the severity columns to one 0 while no row carries a CVE", async () => {
    answer = (body) =>
      body.name === "html-minifier"
        ? found("html-minifier", { tree: { total: 1, hidden: [], cves: [{ id: "CVE-2022-37620", severity: "HIGH", fixedIn: "" }], cveDatabase: "2026-12-01T06:12:00Z", peers: [], missing: [] } })
        : found(body.name)
    withClient(<AddCheck />)
    type("zod")
    await screen.findByText("colinhacks")
    expect(screen.getByRole("columnheader", { name: /Known CVEs/ })).toBeInTheDocument()
    expect(screen.queryByRole("columnheader", { name: "critical" })).toBeNull()
    expect(screen.getByTestId("cve-totals")).toHaveTextContent(/^0$/)
    type("html-minifier")
    await waitFor(() => expect(screen.getByRole("columnheader", { name: "critical" })).toBeInTheDocument())
    expect(screen.getAllByTestId("cve-total").map((c) => c.textContent)).toEqual(["0", "1", "0", "0"])
  })

  it("opens the majors in place and looks the row up again on a choice", async () => {
    answer = (body) => found("zod", { version: body.version ?? "4.1.12", majors: ["4.1.12", "3.25.76"] })
    withClient(<AddCheck />)
    type("zod")
    const version = await within(rowOf("zod")).findByRole("button", { name: /4\.1\.12/ })
    expect(version).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(version)
    expect(version).toHaveAttribute("aria-expanded", "true")
    fireEvent.click(screen.getByRole("button", { name: /^3\.25\.76/ }))
    await waitFor(() => expect(lookups().at(-1)).toEqual({ ecosystem: "npm", name: "zod", version: "3.25.76" }))
    expect(await within(rowOf("zod")).findByRole("button", { name: /3\.25\.76/ })).toBeInTheDocument()
  })

  it("offers no choice for a package with one major", async () => {
    withClient(<AddCheck />)
    type("zod")
    await screen.findByText("colinhacks")
    expect(within(rowOf("zod")).queryByRole("button", { name: /4\.1\.12/ })).toBeNull()
    expect(within(rowOf("zod")).getByText("4.1.12")).toBeInTheDocument()
  })

  it("opens each CVE with its severity and its fix, not on the registry, or No fixed version", async () => {
    const cves = [
      { id: "CVE-2024-0001", severity: "HIGH", fixedIn: "1.12.3", fixPublished: true },
      { id: "CVE-2024-0002", severity: "MEDIUM", fixedIn: "1.13.0", fixPublished: false },
      { id: "CVE-2024-0003", severity: "LOW", fixedIn: "" },
    ]
    answer = () => found("axios", { tree: { total: 1, hidden: [], cves, cveDatabase: "2026-12-01T06:12:00Z", peers: [], missing: [] } })
    withClient(<AddCheck />)
    type("axios")
    const count = await within(rowOf("axios")).findByRole("button", { name: "1 high CVE on axios" })
    fireEvent.click(count)
    expect(count).toHaveAttribute("aria-expanded", "true")
    const list = screen.getByRole("list", { name: "Known CVEs of axios" })
    expect(within(list).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "CVE-2024-0001highFixed in 1.12.3",
      "CVE-2024-0002medium1.13.0 not on npm",
      "CVE-2024-0003lowNo fixed version",
    ])
  })

  it("closes an unknown row in red with its remove button", async () => {
    answer = (body) => ({ name: body.name, ecosystem: "npm", state: "unknown", publisher: { state: "not-available" }, licence: { state: "not-available" } })
    withClient(<AddCheck />)
    type("zod-openapi-generatorr")
    const row = rowOf("zod-openapi-generatorr")
    expect(await within(row).findByText("No package with this name on npm")).toBeInTheDocument()
    expect(row).toHaveAttribute("data-tone", "bad")
    expect(within(row).getByRole("button", { name: "Remove zod-openapi-generatorr" })).toBeInTheDocument()
    expect(screen.getByText("1 package to fix first")).toBeInTheDocument()
  })

  it("closes a malformed row in red naming the rule it breaks", async () => {
    answer = (body) => ({ name: body.name, ecosystem: "npm", state: "malformed", rule: "A name holds no capital letter", publisher: { state: "not-available" }, licence: { state: "not-available" } })
    withClient(<AddCheck />)
    type("LeftPad")
    const row = rowOf("LeftPad")
    expect(await within(row).findByText("A name holds no capital letter")).toBeInTheDocument()
    expect(row).toHaveAttribute("data-tone", "bad")
    expect(within(row).getByRole("button", { name: "Remove LeftPad" })).toBeInTheDocument()
    expect(screen.getByText("1 package to fix first")).toBeInTheDocument()
  })

  it("moves focus to the names field after a remove", async () => {
    answer = (body) => ({ name: body.name, ecosystem: "npm", state: "unknown", publisher: { state: "not-available" }, licence: { state: "not-available" } })
    withClient(<AddCheck />)
    type("zod-openapi-generatorr")
    const remove = await within(rowOf("zod-openapi-generatorr")).findByRole("button", { name: "Remove zod-openapi-generatorr" })
    remove.focus()
    fireEvent.click(remove)
    expect(screen.getByLabelText("Package names")).toHaveFocus()
  })

  it("labels the remove column for every reader", () => {
    answer = (body) => ({ name: body.name, ecosystem: "npm", state: "unknown", publisher: { state: "not-available" }, licence: { state: "not-available" } })
    withClient(<AddCheck />)
    type("left-pad")
    const headers = within(screen.getByRole("table")).getAllByRole("columnheader")
    expect(headers.map((th) => (th.textContent ?? "").trim()).filter((t) => t === "")).toEqual([])
    expect(screen.getByRole("table").parentElement).toHaveClass("relative")
  })

  it("offers Use with the newest accepted version and no threshold", async () => {
    answer = (body) =>
      body.version === "7.2.4"
        ? found("vite", { state: "too-new", version: "7.2.4", accepted: "7.1.12", published: "2026-11-29T08:00:00Z", majors: ["7.1.12"] })
        : found("vite", { version: body.version ?? "7.1.12", majors: ["7.1.12"] })
    withClient(<AddCheck />)
    type("vite@7.2.4")
    const use = await screen.findByRole("button", { name: "Use 7.1.12" })
    const row = rowOf("vite")
    expect(row).toHaveAttribute("data-tone", "warn")
    expect(screen.getByText("Too new for this instance")).toBeInTheDocument()
    expect(within(row).getByText("29 Nov")).toHaveClass("text-warn")
    expect(document.body.textContent).not.toMatch(/\b7 days\b|minimum|release age/i)
    fireEvent.click(use)
    await waitFor(() => expect(lookups().at(-1)).toEqual({ ecosystem: "npm", name: "vite", version: "7.1.12" }))
    await waitFor(() => expect(screen.queryByText("Too new for this instance")).toBeNull())
  })

  it("shows the first identifier and +n, opening the whole expression in place", async () => {
    const expression = "BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0"
    answer = () => found("numpy", { licence: { state: "stated", expression } })
    withClient(<AddCheck />)
    type("numpy")
    const more = await screen.findByRole("button", { name: "4 more licences of numpy" })
    expect(more).toHaveTextContent("+4")
    expect(within(rowOf("numpy")).getByText("BSD-3-Clause")).toBeInTheDocument()
    fireEvent.click(more)
    expect(more).toHaveAttribute("aria-expanded", "true")
    expect(screen.getByText(expression)).toBeInTheDocument()
  })

  it("says Not stated for a version with none", async () => {
    answer = () => found("left-pad", { licence: { state: "not-stated" } })
    withClient(<AddCheck />)
    type("left-pad")
    expect(await within(rowOf("left-pad")).findByText("Not stated")).toBeInTheDocument()
  })

  it("shows the publisher's state in words", async () => {
    answer = (body) =>
      body.name === "plone.namedfile"
        ? found(body.name, { ecosystem: "pip", publisher: { state: "no-attestation" } })
        : body.name === "zope.interface"
          ? found(body.name, { ecosystem: "pip", publisher: { state: "not-available" }, published: undefined })
          : found(body.name, { ecosystem: "pip", publisher: { state: "named", name: "psf/requests" } })
    withClient(<AddCheck />)
    fireEvent.click(screen.getByRole("button", { name: "pip" }))
    type("requests plone.namedfile zope.interface")
    expect(await within(rowOf("requests")).findByText("psf/requests")).toBeInTheDocument()
    expect(await within(rowOf("plone.namedfile")).findByText("No attestation")).toBeInTheDocument()
    const missing = rowOf("zope.interface")
    await waitFor(() => expect(within(missing).getAllByRole("cell")[3]).toHaveTextContent(/^Not available$/))
    expect(within(missing).queryByText("No attestation")).toBeNull()
  })

  it("renders registry texts as text", async () => {
    const html = "<img src=x onerror=alert(1)>"
    answer = () => found("evil", { publisher: { state: "named", name: html }, licence: { state: "stated", expression: `<b>MIT</b>` } })
    withClient(<AddCheck />)
    type("evil")
    expect(await within(rowOf("evil")).findByText(html)).toBeInTheDocument()
    expect(within(rowOf("evil")).getByText("<b>MIT</b>")).toBeInTheDocument()
    expect(document.querySelector("img[src=x]")).toBeNull()
    expect(document.querySelector("b")).toBeNull()
  })

  it("announces Looking up once per batch", async () => {
    withClient(<AddCheck />)
    const status = screen.getByRole("status")
    expect(status).toHaveTextContent(/^$/)
    type("zod axios ws")
    expect(status).toHaveTextContent(/^Looking up 3 packages$/)
    await screen.findAllByText("colinhacks")
    await waitFor(() => expect(screen.queryAllByText("Looking up")).toHaveLength(0))
    expect(status).toHaveTextContent(/^$/)
    type("date-fns")
    expect(status).toHaveTextContent(/^Looking up 1 package$/)
  })

  it("sends the versions Check took on Analyse and opens the crossing", async () => {
    withClient(<AddCheck />)
    type("zod")
    await screen.findByText("colinhacks")
    const analyse = screen.getByRole("button", { name: "Analyse" })
    expect(analyse).not.toHaveAttribute("aria-disabled")
    fireEvent.click(analyse)
    await waitFor(() => expect(navigate).toHaveBeenCalledWith({ to: "/crossings/$projectId", params: { projectId: "zod-1a2b3c" } }))
    const sent = fetchSpy.mock.calls.find(([url]) => String(url) === "/api/adds")
    expect(JSON.parse(String(sent?.[1]?.body))).toEqual({ ecosystem: "npm", packages: [{ name: "zod", version: "4.1.12" }] })
  })

  it("sends the moves of the conflicts settled on the peer's version only", async () => {
    const peer = (name: string) => ({ dependency: "react-quill", version: "2.0.0", peer: name, range: "^18.0.0", projectVersion: "19.1.0", needed: "18.3.1", moves: [{ name, version: "18.3.1" }] })
    answer = (body) => found(body.name, { version: "2.0.0", tree: { total: 1, hidden: [], cves: [], cveDatabase: "2026-11-30T23:30:00Z", peers: [peer("react"), peer("react-dom")], missing: [] } })
    const inner = fetchSpy.getMockImplementation()!
    fetchSpy.mockImplementation(async (input, init) => (String(input) === "/api/projects/web" ? json({ id: "web", name: "web", ecosystem: "npm", analyses: [], exports: [] }) : inner(input, init)))
    withClient(<AddCheck project="web" />)
    type("react-quill")
    fireEvent.click(await screen.findByRole("button", { name: "react-dom 18.3.1" }))
    await waitFor(() => expect(screen.getByRole("button", { name: "react-dom 18.3.1" })).toHaveAttribute("aria-pressed", "true"))
    expect(screen.getByRole("button", { name: "react 18.3.1" })).toHaveAttribute("aria-pressed", "false")
    await waitFor(() => expect(screen.getByRole("button", { name: "Analyse" })).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(screen.getByRole("button", { name: "Analyse" }))
    await waitFor(() => expect(fetchSpy.mock.calls.some(([url]) => String(url) === "/api/adds")).toBe(true))
    const sent = fetchSpy.mock.calls.find(([url]) => String(url) === "/api/adds")
    expect(JSON.parse(String(sent?.[1]?.body)).moves).toEqual([{ name: "react-dom", version: "18.3.1" }])
  })

  it("reads Home › Add on the add's page", () => {
    expect(onlineCrumbs("/add")).toEqual([{ label: "Home", to: "/" }, { label: "Add" }])
  })
  it("says The newest only of a package at its newest version", () => {
    const conflict = { peer: "react", projectVersion: "19.1.0", needed: "18.3.1", range: "^18.0.0", moves: [] }
    const { rerender } = render(<AddConflict conflict={{ ...conflict, packages: [{ name: "use-sync-external-store", newest: "1.2.2", named: true }] }} keepProject onChoose={vi.fn()} />)
    expect(screen.getByText("use-sync-external-store 1.2.2 needs react 18.3.1.")).toBeInTheDocument()
    rerender(<AddConflict conflict={{ ...conflict, packages: [{ name: "use-sync-external-store", newest: "1.6.0" }] }} keepProject onChoose={vi.fn()} />)
    expect(screen.getByText("The newest use-sync-external-store 1.6.0 needs react 18.3.1.")).toBeInTheDocument()
  })
})

describe("Add, refusals and signals at Check", () => {
  const registry = { kind: "registry", host: "registry.npmjs.org" }
  const seen = "2026-12-01"
  const checked = { checkedAt: "2026-12-01T09:42:00Z" }
  const malicious: Lookup = {
    ...found("vite-plugin-env-loader", { version: "1.0.4" }),
    state: "refused",
    tree: undefined,
    refused: { kind: "malicious", entries: [{ name: "vite-plugin-env-loader", version: "1.0.4", id: "MAL-2026-1234", published: "2026-11-29T10:00:00Z", modified: "2026-11-30T10:00:00Z", summary: "Every version sends .env files to a remote host when installed." }] },
  }
  const provenance = (version: string) => ({
    kind: "provenance-gone" as const,
    seen,
    source: registry,
    facts: { attested: false, before: { version, published: "2026-10-01T08:00:00Z", repository: "github.com/acme/fast-equals-deep", workflow: ".github/workflows/release.yml", ref: "refs/tags/v3.2.0", logIndex: 148203311 } },
  })
  const newPublisher = { kind: "new-publisher" as const, seen, source: registry, facts: { publisher: "mkoval-dev", earlier: [{ from: "1.0.0", to: "3.2.0", count: 37, firstDate: "2024-01-01", lastDate: "2026-10-01", publisher: "GitHub Actions" }], earlierCount: 1 } }
  const newPackage = { kind: "new-package" as const, seen, source: registry, facts: { created: "2026-11-27T08:00:00Z", versions: 1 } }
  const highCve = { total: 1, hidden: [], cves: [{ id: "CVE-2023-30533", severity: "HIGH", fixedIn: "" }, { id: "CVE-2024-22363", severity: "HIGH", fixedIn: "" }], cveDatabase: "2026-11-30T23:30:00Z", peers: [], missing: [] }
  const PLAIN = Array.from({ length: 19 }, (_, i) => `plain-${String(i).padStart(2, "0")}`)
  const signalled = (name: string): Lookup => {
    if (name === "fast-equals-deep") return found(name, { ...checked, version: "3.2.1", publisher: { state: "named", name: "mkoval-dev" }, signals: [newPublisher, provenance("3.2.0")] })
    if (name === "pino-pretty-colors") return found(name, { ...checked, version: "1.4.0", signals: [provenance("1.3.9")] })
    if (name === "zustand-persist-sync") return found(name, { ...checked, version: "0.1.0", signals: [newPackage] })
    if (name === "plain-07") return found(name, { ...checked, tree: highCve, signals: [] })
    return found(name, { ...checked, signals: [] })
  }
  const table = () => screen.getByRole("table")

  it("shows a refused package before the table, outside the count, with Remove only", async () => {
    answer = (body) => (body.name === "vite-plugin-env-loader" ? malicious : found(body.name, { ...checked, signals: [] }))
    withClient(<AddCheck />)
    type("zod vite-plugin-env-loader")
    const refused = await screen.findByRole("region", { name: /^Refused/ })
    expect(within(refused).getByRole("heading")).toHaveTextContent("Refused 1 package listed as malicious")
    expect(refused).toHaveTextContent("Every version sends .env files to a remote host when installed.")
    expect(refused).toHaveTextContent("MAL-2026-1234 · OSV malicious packages, listed 29 Nov")
    expect(within(refused).getAllByRole("button").map((b) => b.getAttribute("aria-label") ?? b.textContent)).toEqual(["Remove vite-plugin-env-loader"])
    expect(refused.compareDocumentPosition(table()) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(within(table()).queryByText("vite-plugin-env-loader")).toBeNull()
    expect(screen.getByRole("columnheader", { name: /^1 package/ })).toBeInTheDocument()
    fireEvent.click(within(refused).getByRole("button", { name: "Remove vite-plugin-env-loader" }))
    expect(screen.queryByRole("region", { name: /^Refused/ })).toBeNull()
    expect(screen.getByRole("button", { name: "Analyse" })).not.toHaveAttribute("aria-disabled")
  })

  it("says a release with wheels only for other platforms has no wheel for the target", async () => {
    answer = (body) =>
      body.name === "pywin32"
        ? { ...found("pywin32", { ecosystem: "pip", version: "312" }), tree: undefined, state: "refused", refused: { kind: "no-wheel", python: "3.11.2", platform: "linux x86_64", files: "other-platforms" } }
        : found(body.name, { ecosystem: "pip", version: body.version ?? "1.0", ...checked, signals: [] })
    withClient(<AddCheck />)
    fireEvent.click(screen.getByRole("button", { name: "pip" }))
    type("pywin32")
    const refused = await screen.findByRole("region", { name: /^Refused/ })
    expect(refused).toHaveTextContent("No wheel for Python 3.11.2 on linux x86_64, only wheels for other platforms.")
    expect(refused).not.toHaveTextContent("source distribution")
  })

  it("says the Python a refused release needs when its Requires-Python refuses the target", async () => {
    answer = (body) =>
      body.name === "soupsieve"
        ? { ...found("soupsieve", { ecosystem: "pip", version: "3.0.2" }), tree: undefined, state: "refused", refused: { kind: "no-wheel", python: "3.11.2", platform: "linux x86_64", files: "requires-python", requiresPython: ">=3.11.5", lowestPython: "3.11.5" } }
        : found(body.name, { ecosystem: "pip", version: body.version ?? "1.0", ...checked, signals: [] })
    withClient(<AddCheck />)
    fireEvent.click(screen.getByRole("button", { name: "pip" }))
    type("soupsieve")
    const refused = await screen.findByRole("region", { name: /^Refused/ })
    expect(refused).toHaveTextContent("Needs Python >=3.11.5, the target runs 3.11.2.")
    expect(refused).not.toHaveTextContent(/source distribution|other platforms/)
  })

  it("offers Use the binary package as the primary", async () => {
    answer = (body) =>
      body.name === "psycopg2"
        ? { ...found("psycopg2", { ecosystem: "pip", version: "2.9.10" }), tree: undefined, state: "refused", refused: { kind: "no-wheel", python: "3.11", platform: "linux x86_64", alternative: "psycopg2-binary", files: "source-only" } }
        : found(body.name, { ecosystem: "pip", version: body.version ?? "2.9.10", ...checked, signals: [] })
    withClient(<AddCheck />)
    fireEvent.click(screen.getByRole("button", { name: "pip" }))
    type("psycopg2")
    const refused = await screen.findByRole("region", { name: /^Refused/ })
    expect(within(refused).getByRole("heading")).toHaveTextContent("1 package with no wheel for the target")
    expect(refused).toHaveTextContent("Only a source distribution for Python 3.11 on linux x86_64.")
    expect(within(refused).getByRole("button", { name: "What a source distribution and a wheel are" })).toBeInTheDocument()
    const buttons = within(refused).getAllByRole("button").filter((b) => !b.getAttribute("aria-expanded"))
    expect(buttons.map((b) => b.getAttribute("aria-label") ?? b.textContent)).toEqual(["Remove psycopg2", "Use psycopg2-binary"])
    expect(buttons[1]).toHaveClass("bg-ink")
    expect(buttons[0]).not.toHaveClass("bg-ink")
    fireEvent.click(buttons[1])
    await waitFor(() => expect(lookups().at(-1)).toEqual({ ecosystem: "pip", name: "psycopg2-binary", version: "2.9.10" }))
    await waitFor(() => expect(screen.queryByRole("region", { name: /^Refused/ })).toBeNull())
    expect(within(table()).getByText("psycopg2-binary")).toBeInTheDocument()
  })

  it("keeps Analyse disabled with what to remove first", async () => {
    answer = (body) => (body.name === "vite-plugin-env-loader" ? malicious : found(body.name, { ...checked, signals: [] }))
    withClient(<AddCheck />)
    type("zod vite-plugin-env-loader")
    await screen.findByRole("region", { name: /^Refused/ })
    const analyse = screen.getByRole("button", { name: "Analyse" })
    expect(analyse).toHaveAttribute("aria-disabled", "true")
    expect(document.getElementById(analyse.getAttribute("aria-describedby") ?? "")).toHaveTextContent("1 refused package to remove first")
  })

  it("puts signalled rows first in counted suites", async () => {
    answer = (body) => signalled(body.name)
    withClient(<AddCheck />)
    type([...PLAIN, "zustand-persist-sync", "pino-pretty-colors", "fast-equals-deep"].join(" "))
    await within(table()).findByText("fast-equals-deep")
    await waitFor(() => expect(screen.getByText((_, el) => el?.tagName === "TH" && el.textContent === "1 package with 2 signals or more")).toBeInTheDocument())
    const order = [...table().querySelectorAll("tbody tr")].map((tr) => tr.textContent ?? "")
    const at = (text: string) => order.findIndex((line) => line.startsWith(text))
    expect(at("1 package with 2 signals or more")).toBeLessThan(at("fast-equals-deep"))
    expect(at("fast-equals-deep")).toBeLessThan(at("2 packages with 1 signal"))
    expect(at("2 packages with 1 signal")).toBeLessThan(at("pino-pretty-colors"))
    expect(at("pino-pretty-colors")).toBeLessThan(at("zustand-persist-sync"))
    expect(within(rowOf("fast-equals-deep")).getByText("mkoval-dev")).toBeInTheDocument()
    const facts = within(table()).getAllByRole("list")[0]
    expect(within(facts).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      expect.stringMatching(/^New publisher.*First version by this account/),
      expect.stringMatching(/^Provenance gone.*No attestation; 3\.2\.0 before it carried one\./),
    ])
    expect(screen.getAllByText("2 signals")[0].closest("tr")).toHaveTextContent(/^2 signals/)
  })

  it("folds the packages with no signal with their CVE counts", async () => {
    answer = (body) => signalled(body.name)
    withClient(<AddCheck />)
    type([...PLAIN, "zustand-persist-sync", "pino-pretty-colors", "fast-equals-deep"].join(" "))
    const fold = await screen.findByRole("button", { name: "19 packages with no signal, 2 high CVEs" })
    expect(fold).toHaveAttribute("aria-expanded", "false")
    expect(within(table()).queryByText("plain-07")).toBeNull()
    const cells = [...(fold.closest("tr")?.querySelectorAll("td") ?? [])].map((td) => td.textContent)
    expect(cells.slice(1, 5).map((text) => text?.replace(/\D/g, ""))).toEqual(["0", "2", "0", "0"])
    fireEvent.click(fold)
    expect(fold).toHaveAttribute("aria-expanded", "true")
    expect(within(rowOf("plain-07")).getByText("colinhacks")).toBeInTheDocument()
    expect(screen.getByRole("columnheader", { name: /^22 packages/ })).toBeInTheDocument()
  })

  it("says how many packages ask a reason in Review", async () => {
    answer = (body) => signalled(body.name)
    withClient(<AddCheck />)
    type("zod fast-equals-deep zustand-persist-sync")
    expect(await screen.findByText("2 packages ask a reason in Review")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Remove zustand-persist-sync" }))
    expect(screen.getByText("1 package asks a reason in Review")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Remove fast-equals-deep" }))
    expect(screen.queryByText(/asks? a reason in Review/)).toBeNull()
  })

  it("says when and against what the packages were checked", async () => {
    answer = (body) => signalled(body.name)
    withClient(<AddCheck />)
    type("zod fast-equals-deep")
    expect(await screen.findByText("Checked today at 10:42 against npm, OSV and the CVE database of 1 Dec")).toBeInTheDocument()
    expect(screen.getByRole("columnheader", { name: /^2 packages.*2 signals/ })).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Remove fast-equals-deep" }))
    expect(screen.getByRole("columnheader", { name: /^1 package.*0 signals/ })).toBeInTheDocument()
  })

  it("says Not available for the signals of a package not checked", async () => {
    answer = (body) => (body.name === "zod" ? found("zod") : signalled(body.name))
    withClient(<AddCheck />)
    type("zod zustand-persist-sync")
    expect(await screen.findByText("Signals not available for 1 package")).toBeInTheDocument()
  })

  it("opens the last attestation in place", async () => {
    answer = (body) => signalled(body.name)
    withClient(<AddCheck />)
    type("fast-equals-deep")
    const open = await screen.findByRole("button", { name: "Last attestation" })
    expect(open).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(open)
    expect(open).toHaveAttribute("aria-expanded", "true")
    expect(within(table()).getByText("148203311")).toBeInTheDocument()
    expect(within(table()).getByText("refs/tags/v3.2.0")).toBeInTheDocument()
  })

  it("opens the term at its first appearance only", async () => {
    answer = (body) => signalled(body.name)
    withClient(<AddCheck />)
    type("fast-equals-deep pino-pretty-colors")
    await within(table()).findByText("pino-pretty-colors")
    await waitFor(() => expect(screen.getAllByText("Provenance gone")).toHaveLength(2))
    expect(screen.getAllByRole("button", { name: "What provenance and an attestation are" })).toHaveLength(1)
    expect(screen.getAllByRole("button", { name: "What signals are" })).toHaveLength(1)
  })
})
