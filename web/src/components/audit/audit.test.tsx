import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { Audit } from "@/import/api/queries"
import { OFFLINE_PLACES, offlineCrumbs } from "@/import/lib/places"
import { routeTree } from "@/import/routeTree.gen"
import { dayWords } from "@/lib/signals"

import { carriedWords, counted, currentMonth, monthRange } from "./audit"

// Los Angeles sits west of UTC: the evening of 30 Nov there is already 1 Dec in UTC, and 1 Nov 2026 is the day its clocks go back.
vi.hoisted(() => {
  ;(globalThis as unknown as { process: { env: Record<string, string> } }).process.env.TZ = "America/Los_Angeles"
})

type Row = Audit["imports"][number]

const NOW = "2026-12-01T05:00:00Z"
const REASON_CVE = "We only parse spreadsheets our own export writes. SheetJS ships 0.19.3 outside the npm registry."
const REASON_JUMP = "The new router needs React 19. On staging since 14 Nov, no regression in the kiosk flows."

let n = 0
function row(over: Partial<Row> = {}): Row {
  n++
  return {
    id: `20261120T09${String(n).padStart(2, "0")}00Z-e00000${String(n).padStart(2, "0")}`, importer: "lea.martin", createdAt: "2026-11-20T09:41:00Z", outcome: "complete", ecosystem: "npm",
    file: "packages_npm.tar.gz", packages: { inNexus: 10, total: 10 }, review: { state: "not-recorded" },
    ...over,
  }
}

const crossing = (project: string, packages: number) => ({ project, sealedAt: "2026-11-19T08:00:00Z", packages })

const WEB = row({
  id: "20261126T094100Z-e0000001", createdAt: "2026-11-26T09:41:00Z", crossing: crossing("web-portal", 1284), packages: { inNexus: 1284, total: 1284 },
  review: {
    state: "kept", figures: { updated: 17, cvesBefore: [1, 10, 11, 3, 0], cvesAfter: [0, 1, 1, 0, 0], carried: 1, jumps: 2 }, signalsChecked: true,
    carried: [
      { kind: "cve", subject: "xlsx@0.18.5", ids: ["CVE-2023-30533"], reason: REASON_CVE },
      { kind: "jump", subject: "React 19", moves: 2, reason: REASON_JUMP },
    ],
  },
})
const SEARCH = row({
  importer: "ines.haddad", createdAt: "2026-11-25T18:00:00Z", crossing: crossing("search-indexer", 412), packages: { inNexus: 412, total: 412 },
  review: { state: "kept", figures: { updated: 4, cvesBefore: [0, 3, 5, 2, 0], cvesAfter: [0, 1, 2, 1, 0], carried: 0, jumps: 0 }, carried: [], signalsChecked: true },
})
const FAILED = row({
  importer: "karim.benali", createdAt: "2026-11-25T12:00:00Z", outcome: "incomplete", crossing: crossing("admin-console", 860), packages: { inNexus: 857, total: 860 },
  review: { state: "kept", figures: { updated: 2, cvesBefore: [0, 1, 4, 0, 0], cvesAfter: [0, 0, 0, 0, 0], carried: 0, jumps: 2 }, carried: [{ kind: "jump", subject: "vite", moves: 2, reason: "Builds on Node 22" }], signalsChecked: true },
})
const REFUSED = row({ importer: "karim.benali", createdAt: "2026-11-24T12:00:00Z", outcome: "refused", file: "pdf-renderer-2026-11-24.tar.gz", packages: { inNexus: 0, total: 0 }, review: { state: "not-read" } })
const OLD = row({ importer: "m.lefevre-ext", createdAt: "2026-11-23T12:00:00Z", file: "docs-site.tar.gz", packages: { inNexus: 318, total: 318 }, review: { state: "not-carried" } })
const FIGURES = row({
  importer: "ines.haddad", createdAt: "2026-11-19T12:00:00Z", crossing: crossing("kiosk-ui", 1107), packages: { inNexus: 1107, total: 1107 },
  review: { state: "figures", figures: { updated: 9, cvesBefore: [0, 4, 6, 2, 0], cvesAfter: [0, 2, 3, 1, 0], carried: 1, jumps: 2 } },
})
const RUNNING = row({ importer: "m.lefevre-ext", createdAt: "2026-11-27T12:00:00Z", outcome: "running", crossing: crossing("docs-site", 318), packages: { inNexus: 100, total: 318 }, review: { state: "waiting" } })

const NOVEMBER = [WEB, SEARCH, FAILED, REFUSED, OLD, FIGURES, RUNNING]

const REASON_SIGNAL = "The project moved its releases to a new npm account on 27 Nov, said in its repository's release notes."
const REASON_PIN = "Held at the version the earlier account published."
const SIGNALLED: Row["review"]["carried"] & object = [
  {
    kind: "signal", subject: "@floating-ui/dom@1.7.4", signals: 2, reason: REASON_SIGNAL,
    facts: [
      { kind: "provenance-gone", seen: "2026-12-01", source: { kind: "registry", host: "registry.npmjs.org" }, fact: { attested: false } },
      { kind: "new-publisher", seen: "2026-12-01", source: { kind: "registry", host: "registry.npmjs.org" }, fact: { account: "fui-release" } },
    ],
  },
  { kind: "signal", subject: "axios@1.12.2", signals: 1, reason: "Attested from the same repository and workflow as 1.12.1." },
  { kind: "pin", subject: "colord@2.9.3", from: "2.9.4", reason: REASON_PIN },
]

const audit = (imports: Row[], over: Partial<Audit> = {}): Audit => ({ from: "", to: "", imports, more: 0, damaged: 0, total: imports.length, oldest: "2026-09-03T10:00:00Z", ...over })

let answer: () => Response
let calls: string[]

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": status < 400 ? "application/json" : "application/problem+json" } })

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] })
  vi.setSystemTime(new Date(NOW))
  calls = []
  answer = () => json(audit(NOVEMBER))
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    calls.push(url)
    return url.endsWith("/me") ? json({ user: "bob", publicKeySha256: "" }) : answer()
  }))
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

async function open(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const router = createRouter({ routeTree, history: createMemoryHistory({ initialEntries: [path] }) })
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  await screen.findByRole("heading", { level: 1, name: "Audit" })
  return router
}

const table = () => screen.getByRole("table")
const bodyRows = () => within(table()).getAllByRole("row").filter((r) => r.closest("tbody"))
const rowOf = (text: string) => bodyRows().find((r) => r.textContent?.includes(text)) as HTMLElement

describe("the audit", () => {
  it("opens the current month newest first", async () => {
    answer = () => json(audit([OLD, WEB, REFUSED, SEARCH]))
    await open("/audit")
    expect(await screen.findByText("November 2026")).toBeInTheDocument()
    expect(calls).toContain(`/api/audit?from=${encodeURIComponent("2026-11-01T07:00:00.000Z")}&to=${encodeURIComponent("2026-12-01T08:00:00.000Z")}`)
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    expect(bodyRows().map((r) => r.querySelector("th")?.textContent)).toEqual([
      expect.stringContaining("web-portal · 26 Nov"), expect.stringContaining("search-indexer · 25 Nov"), expect.stringContaining("pdf-renderer"), expect.stringContaining("docs-site.tar.gz"),
    ])
  })

  it("disables the next month on the current month with its reason and the previous on the oldest import's month", async () => {
    answer = () => json(audit(NOVEMBER, { oldest: "2026-11-02T10:00:00Z" }))
    await open("/audit")
    const next = await screen.findByRole("button", { name: "December 2026" })
    expect(next).toHaveAttribute("aria-disabled", "true")
    expect(next).toHaveAccessibleDescription("November 2026 is the current month")
    const previous = screen.getByRole("button", { name: "October 2026" })
    await waitFor(() => expect(previous).toHaveAttribute("aria-disabled", "true"))
    expect(previous).toHaveAccessibleDescription("No import before November 2026")
  })

  it("keeps the month in the address", async () => {
    const router = await open("/audit?month=2026-10")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    expect(screen.getByText("October 2026")).toBeInTheDocument()
    expect(calls).toContain(`/api/audit?from=${encodeURIComponent("2026-10-01T07:00:00.000Z")}&to=${encodeURIComponent("2026-11-01T07:00:00.000Z")}`)
    const previous = await screen.findByRole("button", { name: "September 2026" })
    await waitFor(() => expect(previous).not.toHaveAttribute("aria-disabled"))
    fireEvent.click(previous)
    await waitFor(() => expect(router.state.location.search).toEqual({ month: "2026-09" }))
    expect(await screen.findByText("September 2026")).toBeInTheDocument()
    expect(previous).toBe(screen.getByRole("button", { name: "August 2026" }))
    fireEvent.click(screen.getByRole("button", { name: "October 2026" }))
    await waitFor(() => expect(router.state.location.search).toEqual({ month: "2026-10" }))
  })

  it("replaces a month later than the current one or malformed with the current month", async () => {
    for (const asked of ["2027-03", "november", "2026-00", "2026-13"]) {
      const router = await open(`/audit?month=${asked}`)
      await waitFor(() => expect(router.state.location.search).toEqual({ month: "2026-11" }))
      cleanup()
    }
  })

  it("shows each row's crossing linked to its report, its figures, what it carried in words, its importer and its result", async () => {
    await open("/audit?month=2026-11")
    const link = await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    expect(link).toHaveAttribute("href", "/reports/lea.martin/20261126T094100Z-e0000001")
    const web = rowOf("web-portal")
    expect(web).toHaveTextContent("npm · 1,284 packages")
    expect(web).toHaveTextContent(/10\s*to\s*1/)
    expect(web).toHaveTextContent("−9")
    expect(within(web).getByRole("button", { name: "1 known CVE, 2 major jumps" })).toBeInTheDocument()
    expect(web).toHaveTextContent("lea.martin")
    expect(web).toHaveTextContent("In Nexus")
    expect(rowOf("admin-console")).toHaveTextContent("Failed")
    expect(rowOf("admin-console")).toHaveTextContent("3 not in Nexus")
    expect(rowOf("pdf-renderer")).toHaveTextContent("Refused")
    expect(rowOf("docs-site · 27 Nov")).toHaveTextContent("In progress")
    expect(within(rowOf("docs-site · 27 Nov")).getByRole("link", { name: "docs-site · 27 Nov" })).toHaveAttribute("href", "/reports/m.lefevre-ext/" + RUNNING.id)
  })

  it("draws no Imported column", async () => {
    await open("/audit?month=2026-11")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    const names = within(table()).getAllByRole("columnheader").map((h) => h.textContent?.trim())
    expect(names).not.toContain("Imported")
    expect(names.some((t) => /^Imported\b(?! by)/.test(t ?? ""))).toBe(false)
  })

  it("opens the carried items under the row with their reasons and no author, and closes them on a second press", async () => {
    await open("/audit?month=2026-11")
    const button = await screen.findByRole("button", { name: "1 known CVE, 2 major jumps" })
    expect(button).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(button)
    expect(button).toHaveAttribute("aria-expanded", "true")
    expect(screen.queryByRole("dialog")).toBeNull()
    const items = rowOf("web-portal").nextElementSibling as HTMLElement
    expect(button).toHaveAttribute("aria-controls", items.querySelector("[id]")?.id)
    expect(items).toHaveTextContent(REASON_CVE)
    expect(items).toHaveTextContent(REASON_JUMP)
    expect(items).toHaveTextContent("xlsx@0.18.5")
    expect(items).toHaveTextContent("CVE-2023-30533")
    expect(items).toHaveTextContent("React 19")
    expect(items).not.toHaveTextContent("lea.martin")
    fireEvent.click(button)
    expect(button).toHaveAttribute("aria-expanded", "false")
    expect(screen.queryByText(REASON_CVE)).toBeNull()
  })

  it("shows an opened peer conflict's range and reason as text", async () => {
    const evil = "<img src=x onerror=alert(1)><b>bold</b>"
    const peer = { kind: "peer" as const, subject: "legacy-grid@2.0.0", reason: evil, peer: { name: "react", range: `<i>${evil}</i>`, projectVersion: "19.1.0" } }
    answer = () => json(audit([{ ...WEB, review: { ...WEB.review, carried: [peer] } }]))
    await open("/audit?month=2026-11")
    fireEvent.click(await screen.findByRole("button", { name: "1 peer conflict" }))
    const items = rowOf("web-portal").nextElementSibling as HTMLElement
    expect(items.querySelector("img, b, i")).toBeNull()
    expect(within(items).getByText(`peer conflict · react <i>${evil}</i>, project 19.1.0`)).toBeInTheDocument()
    expect(within(items).getByText(evil)).toBeInTheDocument()
  })

  it("ends a row's opened items with how many more the report lists", async () => {
    answer = () => json(audit([{ ...WEB, review: { ...WEB.review, carriedMore: 70 } }]))
    await open("/audit?month=2026-11")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    fireEvent.click(within(rowOf("web-portal")).getByRole("button", { name: /known CVE/ }))
    const items = rowOf("web-portal").nextElementSibling as HTMLElement
    expect(items.querySelector("li:last-child")).toHaveTextContent("and 70 more, listed on the report")
  })

  it("counts the head and foot over complete imports with figures only", async () => {
    await open("/audit?month=2026-11")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    expect(NOVEMBER.filter(counted)).toEqual([WEB, SEARCH, FIGURES])
    const head = table().querySelector("thead") as HTMLElement
    expect(head).toHaveTextContent(/1\s*to\s*0/)
    expect(head).toHaveTextContent(/17\s*to\s*4/)
    expect(head).toHaveTextContent(/22\s*to\s*6/)
    expect(head).toHaveTextContent(/7\s*to\s*2/)
    const foot = table().querySelector("tfoot") as HTMLElement
    for (const change of ["−1", "−13", "−16", "−5"]) expect(within(foot).getByText(change)).toBeInTheDocument()
    expect(foot).toHaveTextContent("3 imports · 2,803 packages")
    expect(foot).toHaveTextContent("2 people")
    expect(foot).toHaveTextContent("1 known CVE, 4 major jumps")
    expect(foot).toHaveTextContent("carried CVEs not recorded for 1 import")
  })

  it("says how many imports are not counted", async () => {
    await open("/audit?month=2026-11")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    expect(table().querySelector("tfoot")).toHaveTextContent("4 imports not counted")
  })

  it("says Not read for a refused import and Not recorded for a record with no figures", async () => {
    await open("/audit?month=2026-11")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    expect(within(rowOf("pdf-renderer")).getByText("Not read")).toBeInTheDocument()
    expect(within(rowOf("docs-site.tar.gz")).getByText("Not recorded")).toBeInTheDocument()
    expect(rowOf("pdf-renderer")).not.toHaveTextContent(/\b0\b/)
    expect(carriedWords(REFUSED)).toBe("Not read")
    expect(carriedWords(OLD)).toBe("Not recorded")
  })

  it("shows a 0.8.0 row's jumps and says its carried CVEs are not recorded", async () => {
    await open("/audit?month=2026-11")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    expect(carriedWords(FIGURES)).toBe("2 major jumps, carried CVEs not recorded")
    expect(rowOf("kiosk-ui")).toHaveTextContent("2 major jumps, carried CVEs not recorded")
    expect(rowOf("kiosk-ui")).toHaveTextContent(/4\s*to\s*2/)
    expect(carriedWords(SEARCH)).toBe("0")
  })

  it("counts signals among Carried with a reason", async () => {
    const signalled = { ...WEB, review: { ...WEB.review, carried: [...(WEB.review.carried ?? []), ...SIGNALLED] } }
    expect(carriedWords(signalled)).toBe("1 known CVE, 2 major jumps, 3 signals, 1 pin")
    expect(carriedWords({ ...SEARCH, review: { ...SEARCH.review, carried: SIGNALLED.slice(0, 1) } })).toBe("2 signals")
    answer = () => json(audit([signalled, SEARCH]))
    await open("/audit?month=2026-11")
    expect(await screen.findByRole("button", { name: "1 known CVE, 2 major jumps, 3 signals, 1 pin" })).toBeInTheDocument()
    expect(table().querySelector("tfoot")).toHaveTextContent("1 known CVE, 2 major jumps, 3 signals, 1 pin")
    expect(within(rowOf("web-portal")).getByText("3 signals")).toHaveClass("text-warn")
    expect(within(table().querySelector("tfoot") as HTMLElement).getByText("3 signals")).toHaveClass("text-warn")
    expect(within(rowOf("web-portal")).getByText(/1 known CVE/)).not.toHaveClass("text-warn")
  })

  it("opens each signal with its kind, fact, seen stamp and reason, and each pin with the version the resolve would have taken", async () => {
    answer = () => json(audit([{ ...WEB, review: { ...WEB.review, carried: SIGNALLED } }]))
    await open("/audit?month=2026-11")
    fireEvent.click(await screen.findByRole("button", { name: "3 signals, 1 pin" }))
    const items = within(rowOf("web-portal").nextElementSibling as HTMLElement).getAllByRole("listitem")
    expect(items[0]).toHaveTextContent("@floating-ui/dom@1.7.4")
    expect(items[0]).toHaveTextContent("Provenance gone no attestation")
    expect(items[0]).toHaveTextContent("New publisher by fui-release")
    expect(within(items[0]).getByText("Provenance gone")).toHaveClass("text-warn")
    expect(within(items[0]).getAllByText(`seen ${dayWords("2026-12-01")} · npm registry`)).toHaveLength(1)
    expect(items[0]).toHaveTextContent(REASON_SIGNAL)
    expect(items[0]).not.toHaveTextContent("Facts not recorded")
    expect(items[1]).toHaveTextContent("1 signal")
    expect(items[1]).toHaveTextContent("Facts not recorded; the report lists them.")
    expect(items[2]).toHaveTextContent("colord@2.9.3")
    expect(items[2]).toHaveTextContent("pin · the resolve would have taken 2.9.4")
    expect(items[2]).toHaveTextContent(REASON_PIN)
    for (const item of items) expect(item).not.toHaveTextContent(/yanked/i)
  })

  it("shows Signals not checked for an older import", async () => {
    const older = { ...WEB, review: { ...WEB.review, signalsChecked: undefined } }
    answer = () => json(audit([older, SEARCH, FIGURES]))
    await open("/audit?month=2026-11")
    const cell = (await screen.findByRole("button", { name: "1 known CVE, 2 major jumps" })).closest("td") as HTMLElement
    expect(within(cell).getByText("Signals not checked")).toBeInTheDocument()
    expect(within(rowOf("search-indexer")).queryByText("Signals not checked")).toBeNull()
    expect(within(rowOf("kiosk-ui")).getByText("Signals not checked")).toBeInTheDocument()
    const foot = table().querySelector("tfoot") as HTMLElement
    expect(within(foot).getByText("2 imports not checked")).toHaveClass("block", "text-muted")
    expect(within(foot).getByText(/1 known CVE/)).not.toHaveTextContent("not checked")
  })

  it("opens a pip row's signals with PyPI as their source", async () => {
    const facts = [{ kind: "look-alike" as const, seen: "2026-11-27", source: { kind: "popular" as const, list: "2026-11-20 sha256:aa" }, fact: { like: "requests" } }]
    const pip = { ...WEB, ecosystem: "pip" as const, review: { ...WEB.review, carried: [{ kind: "signal" as const, subject: "reqeusts@2.32.0", signals: 1, facts, reason: REASON_SIGNAL }] } }
    answer = () => json(audit([pip]))
    await open("/audit?month=2026-11")
    fireEvent.click(await screen.findByRole("button", { name: "1 signal" }))
    const item = within(rowOf("web-portal").nextElementSibling as HTMLElement).getByRole("listitem")
    expect(within(item).getByText(`seen ${dayWords("2026-11-27")} · PyPI downloads, ${dayWords("2026-11-20")}`)).toBeInTheDocument()
  })

  it("counts the carried items the audit left out of a row", () => {
    expect(carriedWords({ ...WEB, review: { ...WEB.review, carriedMore: 70 } })).toBe("1 known CVE, 2 major jumps, and 70 more carried items")
    expect(carriedWords({ ...WEB, review: { ...WEB.review, carriedMore: 1 } })).toBe("1 known CVE, 2 major jumps, and 1 more carried item")
    expect(carriedWords({ ...SEARCH, review: { ...SEARCH.review, carriedMore: 1200 } })).toBe("1,200 carried items")
  })

  it("says Nothing crossed this month and keeps Export CSV active", async () => {
    answer = () => json(audit([], { total: 0 }))
    const saved: Blob[] = []
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: (b: Blob) => (saved.push(b), "blob:x"), revokeObjectURL: () => {} }))
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {})
    await open("/audit?month=2026-11")
    expect(await screen.findByText("Nothing crossed this month")).toBeInTheDocument()
    const exportButton = screen.getByRole("button", { name: "Export CSV" })
    expect(exportButton).toBeEnabled()
    expect(exportButton).not.toHaveAttribute("aria-disabled")
    fireEvent.click(exportButton)
    expect(click).toHaveBeenCalledOnce()
    expect(saved).toHaveLength(1)
    expect(await screen.findByRole("status")).toHaveTextContent("Saved sealift-audit-2026-11.csv")
    click.mockRestore()
  })

  it("says how many records of the month could not be read", async () => {
    answer = () => json(audit(NOVEMBER, { damaged: 3 }))
    await open("/audit?month=2026-11")
    expect(await screen.findByText("3 records of this month could not be read.")).toBeInTheDocument()
  })

  it("names the CSV for the current month when the address asks for a later one", async () => {
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => {} }))
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {})
    await open("/audit?month=2099-01")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    fireEvent.click(screen.getByRole("button", { name: "Export CSV" }))
    expect(await screen.findByRole("status")).toHaveTextContent("Saved sealift-audit-2026-11.csv")
    click.mockRestore()
  })

  it("says when the audit was read", async () => {
    await open("/audit?month=2026-11")
    expect(await screen.findByText("As of today, 21:00")).toBeInTheDocument()
  })

  it("says another audit is running and keeps the page usable", async () => {
    answer = () => json({ type: "about:blank", title: "Too many requests", status: 429, detail: "another audit is running; try again shortly" }, 429)
    await open("/audit?month=2026-11")
    expect(await screen.findByText("Another audit is running. Try again in a moment.")).toBeInTheDocument()
    answer = () => json(audit(NOVEMBER))
    fireEvent.click(screen.getByRole("button", { name: "Try again" }))
    expect(await screen.findByRole("link", { name: "web-portal · 26 Nov" })).toBeInTheDocument()
  })

  it("keeps the month's head and total in a sticky header and footer", async () => {
    await open("/audit?month=2026-11")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    expect(table().querySelector("thead")).toHaveClass("sticky")
    expect(table().querySelector("tfoot")).toHaveClass("sticky")
  })

  it("keeps each severity's mark on one line and lets a moved total wrap under it", async () => {
    await open("/audit?month=2026-11")
    await screen.findByRole("link", { name: "web-portal · 26 Nov" })
    const heads = [...table().querySelectorAll("thead tr:nth-child(2) th")]
    expect(heads).toHaveLength(4)
    for (const th of heads) {
      expect(th.firstElementChild).toHaveClass("whitespace-nowrap")
      expect(th.querySelector("span.mt-1 > span")).toHaveClass("flex-wrap")
      expect(th.querySelector("span.mt-1 > span")).not.toHaveClass("sm:flex-nowrap")
    }
  })

  it("puts Audit in the Offline places", async () => {
    expect(OFFLINE_PLACES.map((p) => [p.to, p.label])).toContainEqual(["/audit", "Audit"])
    expect(offlineCrumbs("/audit")).toEqual([{ label: "Audit" }])
    await open("/audit?month=2026-11")
    const places = screen.getByRole("navigation", { name: "Places" })
    expect(within(places).getByRole("link", { name: "Audit" })).toHaveAttribute("aria-current", "page")
  })

  it("lists 60 imports and a 65-character file name in full", async () => {
    const file = `${"procurement-supplier-onboarding-portal-regenerated-2026-11-1".slice(0, 58)}.tar.gz`
    expect(file).toHaveLength(65)
    const many = Array.from({ length: 60 }, (_, i) => row({ id: `20261115T1000${String(i).padStart(2, "0")}Z-f00000${String(i).padStart(2, "0")}`, createdAt: `2026-11-15T10:00:${String(i).padStart(2, "0")}Z`, outcome: i === 0 ? "refused" : "complete", file, review: i === 0 ? { state: "not-read" } : { state: "not-recorded" } }))
    answer = () => json(audit(many))
    await open("/audit?month=2026-11")
    await screen.findAllByText(file)
    expect(bodyRows()).toHaveLength(60)
    expect(screen.getAllByText(file)[0].className).not.toMatch(/truncate|ellipsis|line-clamp/)
  })
})

describe("monthRange", () => {
  it("runs from local midnight to the next month's local midnight, across a daylight saving change", () => {
    expect(monthRange("2026-11")).toEqual({ from: "2026-11-01T07:00:00.000Z", to: "2026-12-01T08:00:00.000Z" })
    expect(monthRange("2026-03")).toEqual({ from: "2026-03-01T08:00:00.000Z", to: "2026-04-01T07:00:00.000Z" })
    expect(monthRange("2026-12")).toEqual({ from: "2026-12-01T08:00:00.000Z", to: "2027-01-01T08:00:00.000Z" })
    expect(currentMonth(new Date(NOW))).toBe("2026-11")
  })

  it("follows a zone east of UTC", () => {
    const env = (globalThis as unknown as { process: { env: Record<string, string | undefined> } }).process.env
    const zone = env.TZ
    env.TZ = "Asia/Tokyo"
    try {
      expect(monthRange("2026-11")).toEqual({ from: "2026-10-31T15:00:00.000Z", to: "2026-11-30T15:00:00.000Z" })
      expect(currentMonth(new Date("2026-11-30T15:30:00Z"))).toBe("2026-12")
    } finally {
      env.TZ = zone
    }
  })
})
