import { fireEvent, render, screen, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import type { AnalysisResult, ReasonNeed } from "@/api/projects"
import type { components } from "@/api/schema"
import { ReasonsBlock } from "@/components/session/reasons-block"
import { SignalsBand } from "@/components/session/signals-band"
import { requiredReasons } from "@/lib/requiredReasons"

type Signalled = components["schemas"]["Signalled"]
type Signal = components["schemas"]["PackageSignal"]

const seen = "2026-12-02"
const registry = { kind: "registry", host: "registry.npmjs.org" }
const newPublisher = (publisher: string, earlier: NonNullable<Signal["facts"]["earlier"]> = []): Signal => ({ kind: "new-publisher", seen, source: registry, facts: { publisher, earlier, earlierCount: earlier.length } })
const provenanceGone = (version: string): Signal => ({ kind: "provenance-gone", seen, source: registry, facts: { attested: false, before: { version } } })

const colord: Signalled = {
  name: "colord",
  version: "2.9.4",
  direct: true,
  published: "2026-11-29T09:00:00Z",
  dates: ["2021-03-02", "2024-10-02", "2025-03-14"],
  signals: [
    newPublisher("colord-release", [
      { from: "2.0.0", to: "2.9.1", count: 38, firstDate: "2021-04-01", lastDate: "2024-08-01", publisher: "omgovich" },
      { from: "2.9.3", to: "2.9.3", count: 1, firstDate: "2025-03-14", lastDate: "2025-03-14", publisher: "omgovich", repository: "omgovich/colord", workflow: "release.yml" },
    ]),
    provenanceGone("2.9.3"),
  ],
}
const hookForm: Signalled = { name: "react-hook-form", version: "7.63.0", direct: true, published: "2026-11-27T09:00:00Z", dates: ["2021-03-01"], signals: [newPublisher("rhf-release")] }
const tarFs: Signalled = { name: "tar-fs", version: "2.1.4", path: ["puppeteer", "@puppeteer/browsers"], published: "2026-11-26T09:00:00Z", dates: ["2016-01-10"], signals: [newPublisher("tarfs-maint")] }

const env = (globalThis as unknown as { process: { env: Record<string, string | undefined> } }).process.env

/** Renders in a time zone, then gives the machine its own back. */
function inZone(zone: string, render: () => void) {
  const was = env.TZ
  env.TZ = zone
  try {
    render()
  } finally {
    if (was === undefined) delete env.TZ
    else env.TZ = was
  }
}

const need = (s: Signalled, covered = false): ReasonNeed => ({ kind: "signal", dependencies: [`${s.name}@${s.version}`], version: s.version, covered })

function renderBand(signalled: Signalled[], needs: ReasonNeed[], total?: number) {
  const onDecide = vi.fn()
  render(<SignalsBand needs={needs} signalled={signalled} reasons={[]} onDecide={onDecide} total={total} />)
  return { onDecide }
}

describe("SignalsBand", () => {
  it("shows the band above the CVEs with no fix", () => {
    const result: AnalysisResult = {
      target: { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "12.3.4" },
      before: [0, 1, 0, 0, 0],
      warnings: [],
      dependencies: [{ name: "html-minifier", current: "4.0.0", vector: [0, 1, 0, 0, 0], candidates: [], cves: [{ id: "CVE-2022-37620", severity: "HIGH", package: "html-minifier@4.0.0", fixedIn: "" }] }],
      signals: [colord],
    }
    render(
      <ReasonsBlock
        needed={requiredReasons(result, {})}
        reasons={{}}
        result={result}
        onDecide={vi.fn()}
        onJump={vi.fn()}
        signals={{ needs: [need(colord)], signalled: [colord], reasons: [], onDecide: vi.fn() }}
      />,
    )
    const band = screen.getByRole("group", { name: /^2 signals in 1 package/ })
    const cves = screen.getByRole("group", { name: /known CVE/ })
    expect(band.compareDocumentPosition(cves) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it("counts each suite", () => {
    renderBand([tarFs, hookForm, colord], [need(colord), need(hookForm), need(tarFs, true)], 1300)
    expect(screen.getByRole("group", { name: "4 signals in 3 of 1,300 packages, carried with 1 reason" })).toBeInTheDocument()
    const two = screen.getByRole("heading", { name: "1 package with 2 signals" })
    const one = screen.getByRole("heading", { name: "2 packages with 1 signal" })
    expect(two.compareDocumentPosition(one) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    // Worst first, and within a suite the rows that still wait come first.
    const names = [...document.querySelectorAll("[data-reason-name]")].map((n) => n.textContent)
    expect(names).toEqual(["colord", "react-hook-form", "tar-fs"])
  })

  it("names a hidden dependency with what pulls it in", () => {
    const { onDecide } = renderBand([tarFs, colord], [need(colord), need(tarFs)])
    const row = screen.getByText("tar-fs").closest("li")!
    expect(within(row).getByText("Hidden dependency")).toBeInTheDocument()
    expect(within(row).getByText("Pulled in by puppeteer › @puppeteer/browsers")).toBeInTheDocument()
    expect(within(screen.getByText("colord").closest("li")!).getByText("Direct dependency")).toBeInTheDocument()
    fireEvent.click(within(row).getByRole("button", { name: "Decide tar-fs" }))
    expect(onDecide).toHaveBeenCalledWith("signal:tar-fs@2.1.4")
  })

  it("shows a group as one row, 15 names then Show all", () => {
    const members: Signalled[] = Array.from({ length: 20 }, (_, i) => ({
      name: `@aws-sdk/client-${String(i).padStart(2, "0")}`,
      version: "3.901.0",
      ...(i < 3 ? { direct: true } : { path: ["@aws-sdk/client-00"] }),
      published: "2026-12-01T09:00:00Z",
      dates: ["2020-12-15"],
      signals: [newPublisher("aws-sdk-release-bot")],
    }))
    const group: ReasonNeed = { kind: "signal", dependencies: members.map((m) => `${m.name}@${m.version}`), version: "", group: "@aws-sdk aws-sdk-release-bot", covered: false }
    const { onDecide } = renderBand(members, [group])
    expect(screen.getByRole("heading", { name: "20 packages with 1 signal" })).toBeInTheDocument()
    expect(document.querySelectorAll("[data-reason-row]")).toHaveLength(1)
    const row = document.querySelector("[data-reason-row]") as HTMLElement
    expect(within(row).getByText("20 packages")).toBeInTheDocument()
    expect(within(row).getByText("3 direct, 17 hidden")).toBeInTheDocument()
    expect(within(row).getByText("3.901.0")).toBeInTheDocument()
    // The names open in place, so the group fits on one row.
    const names = within(row).getByRole("button", { name: "Packages of @aws-sdk" })
    expect(names).toHaveAttribute("aria-expanded", "false")
    expect(within(row).queryByText("@aws-sdk/client-00")).not.toBeInTheDocument()
    fireEvent.click(names)
    expect(names).toHaveAttribute("aria-expanded", "true")
    expect(within(row).getAllByRole("listitem").filter((li) => li.hasAttribute("data-group-member"))).toHaveLength(15)
    const all = within(row).getByRole("button", { name: "Show all 20 packages" })
    expect(all).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(all)
    expect(all).toHaveAttribute("aria-expanded", "true")
    expect(within(row).getByText("@aws-sdk/client-19")).toBeInTheDocument()
    fireEvent.click(within(row).getByRole("button", { name: "Decide @aws-sdk" }))
    expect(onDecide).toHaveBeenCalledWith(`signal:${group.dependencies.join(",")}`)
  })

  it("gives a group row the version its packages share, and none when they differ", () => {
    const groupOf = (versions: string[], held: string[]) => {
      const members: Signalled[] = versions.map((version, i) => ({ name: `@aws-sdk/client-${i}`, version, direct: true, signals: [newPublisher("aws-sdk-release-bot"), provenanceGone(held[i])] }))
      const group: ReasonNeed = { kind: "signal", dependencies: members.map((m) => `${m.name}@${m.version}`), version: "", group: "@aws-sdk aws-sdk-release-bot", covered: false }
      const view = render(<SignalsBand needs={[group]} signalled={members} reasons={[]} onDecide={vi.fn()} />)
      const row = view.container.querySelector("[data-reason-row]") as HTMLElement
      return { row, unmount: view.unmount }
    }

    const shared = groupOf(["3.901.0", "3.901.0"], ["3.900.0", "3.900.0"])
    expect(shared.row.querySelector("[data-version-change]")).toHaveTextContent("3.900.0 to 3.901.0")
    shared.unmount()

    const movedFromMany = groupOf(["3.901.0", "3.901.0"], ["3.900.0", "3.899.0"])
    expect(movedFromMany.row.querySelector("[data-version-change]")).toBeNull()
    expect(within(movedFromMany.row).getByText("3.901.0")).toBeInTheDocument()
    movedFromMany.unmount()

    const mixed = groupOf(["3.901.0", "3.902.0"], ["3.900.0", "3.900.0"])
    expect(mixed.row.querySelector("[data-version-change]")).toBeNull()
    expect(within(mixed.row).queryByText(/3\.90[12]\.0/)).not.toBeInTheDocument()
  })

  it("opens the earlier versions in place", () => {
    renderBand([colord], [need(colord)])
    const opener = screen.getByRole("button", { name: "Earlier versions of colord" })
    expect(opener).toHaveAttribute("aria-expanded", "false")
    expect(screen.queryByRole("table")).not.toBeInTheDocument()
    fireEvent.click(opener)
    expect(opener).toHaveAttribute("aria-expanded", "true")
    const table = screen.getByRole("table")
    expect(within(table).getByText("2.0.0 to 2.9.1")).toBeInTheDocument()
    expect(within(table).getByText("38 versions")).toBeInTheDocument()
    expect(within(table).getByText("omgovich/colord · release.yml")).toBeInTheDocument()
    expect(within(table).getByText("none")).toBeInTheDocument()
    // The newest earlier version comes first.
    expect(within(table).getAllByRole("row")[1]).toHaveTextContent("2.9.3")
  })

  it("gives the version strip its count in words", () => {
    vi.useFakeTimers({ toFake: ["Date"] })
    vi.setSystemTime(new Date("2026-12-20T12:00:00Z"))
    renderBand([colord], [need(colord)])
    vi.useRealTimers()
    const strip = document.querySelector("[data-version-strip]")!
    expect(strip).toHaveAttribute("aria-hidden", "true")
    expect(strip.querySelectorAll("[data-earlier]")).toHaveLength(3)
    expect(screen.getByText("Published 29 Nov on npm registry · 3 earlier versions since Mar 2021")).toBeInTheDocument()
  })

  it.each(["Europe/Paris", "UTC"])("says how long ago a package was published within a week, then its date (%s)", (zone) => {
    vi.useFakeTimers({ toFake: ["Date"] })
    vi.setSystemTime(new Date("2026-12-02T12:00:00Z"))
    const older: Signalled = { ...hookForm, published: "2026-11-24T09:00:00Z" }
    const today: Signalled = { ...tarFs, published: "2026-12-02T08:00:00Z" }
    inZone(zone, () => renderBand([colord, older, today], [need(colord), need(older), need(today)]))
    vi.useRealTimers()
    expect(screen.getByText(/^Published 3 days ago on npm registry/)).toBeInTheDocument()
    expect(screen.getByText(/^Published 24 Nov on npm registry/)).toBeInTheDocument()
    expect(screen.getByText(/^Published today on npm registry/)).toBeInTheDocument()
  })

  it("counts a published day as a UTC day wherever the viewer sits", () => {
    vi.useFakeTimers({ toFake: ["Date"] })
    vi.setSystemTime(new Date("2026-12-02T20:00:00Z"))
    const today: Signalled = { ...tarFs, published: "2026-12-02" }
    const yesterday: Signalled = { ...hookForm, published: "2026-12-01" }
    inZone("America/Los_Angeles", () => renderBand([today, yesterday], [need(today), need(yesterday)]))
    vi.useRealTimers()
    expect(screen.getByText(/^Published today on npm registry/)).toBeInTheDocument()
    expect(screen.getByText(/^Published yesterday on npm registry/)).toBeInTheDocument()
  })

  it("takes the version the project held before the last of the earlier runs", () => {
    const facts = { ...colord.signals[0].facts, previous: "2.9.2" }
    const held: Signalled = { ...colord, signals: [{ ...colord.signals[0], facts }] }
    renderBand([held], [need(held)])
    const change = document.querySelector("[data-version-change]")!
    expect(change).toHaveTextContent("2.9.2 to 2.9.4")
  })

  it("renders a registry text as text", () => {
    const hostile: Signalled = { ...hookForm, signals: [newPublisher("<img src=x onerror=alert(1)>")] }
    renderBand([hostile], [need(hostile)])
    expect(document.querySelector("img")).toBeNull()
    expect(screen.getByText(/First version by <img src=x onerror=alert\(1\)>/)).toBeInTheDocument()
  })

  it("says a first version when no earlier version is known", () => {
    renderBand([hookForm], [need(hookForm)])
    expect(screen.getByText("First version by rhf-release.")).toBeInTheDocument()
  })

  it("lists the packages whose facts were not read, with no reason asked", () => {
    const unread: Signalled = { name: "left-pad", version: "1.3.0", signals: [], notRead: ["attestation of 1.3.0"] }
    renderBand([colord, unread], [need(colord)])
    const list = screen.getByRole("heading", { name: "Signals not available for 1 package" })
    expect(list).toBeInTheDocument()
    expect(screen.getByText("Not read: attestation of 1.3.0.")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Decide left-pad" })).not.toBeInTheDocument()
  })

  it("lists a package read at two versions once", () => {
    const a: Signalled = { name: "jinja2", version: "3.1.6", signals: [], notRead: ["roles"] }
    const b: Signalled = { name: "jinja2", version: "3.1.2", signals: [], notRead: ["roles"] }
    renderBand([colord, a, b], [need(colord)])
    expect(screen.getByRole("heading", { name: "Signals not available for 1 package" })).toBeInTheDocument()
    expect(screen.getAllByText("jinja2")).toHaveLength(1)
    expect(screen.getByText("3.1.6, 3.1.2")).toBeInTheDocument()
    expect(screen.getByText("Not read: roles.")).toBeInTheDocument()
  })

  it("shows nothing when no signal needs a reason and every fact was read", () => {
    const { container } = render(<SignalsBand needs={[]} signalled={[colord]} reasons={[]} onDecide={vi.fn()} />)
    expect(container).toBeEmptyDOMElement()
  })
})
