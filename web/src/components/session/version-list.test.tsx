import { cleanup, fireEvent, render, screen, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { VersionList, type VersionOption } from "@/components/session/version-list"

// Pillow pinned at 10.0.1: 10.2.0 fixes one CVE, 10.3.0 both (proposed), 10.4.0 is the latest of the line,
// 10.3.1 is no key version, 10.3.2 is yanked, 10.3.3 is past the bound, and 11.0.0 is the jump.
const OPTIONS: VersionOption[] = [
  { version: "10.0.1", label: "Current", analysed: true, counts: [0, 1, 1, 0, 0], key: true },
  { version: "10.2.0", analysed: true, counts: [0, 0, 1, 0, 0], age: "2 years", key: true },
  { version: "10.3.0", label: "Proposed", analysed: true, counts: [0, 0, 0, 0, 0], age: "2 years", key: true },
  { version: "10.3.1", analysed: true, counts: [0, 0, 0, 0, 0], age: "2 years", key: false },
  { version: "10.3.2", blocked: "Yanked", analysed: false, age: "2 years", key: false },
  { version: "10.3.3", analysed: false, age: "2 years", key: false },
  { version: "10.4.0", analysed: true, counts: [0, 0, 0, 0, 0], age: "2 years", key: true },
]
const JUMP: VersionOption = { version: "11.0.0", analysed: true, counts: [0, 0, 0, 0, 0], age: "1 year", key: true }

const onChoose = vi.fn()
const onJump = vi.fn()

function renderList(more: { jump?: VersionOption; chosen?: string } = {}) {
  render(<VersionList pin="Pillow" options={OPTIONS} jump={more.jump} chosen={more.chosen ?? "10.3.0"} onChoose={onChoose} onJump={onJump} />)
}
const radio = (version: string) => screen.getByRole("radio", { name: new RegExp(`^${version.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`) })
const rowOf = (version: string) => radio(version).closest("label") as HTMLElement

beforeEach(() => {
  cleanup()
  onChoose.mockReset()
  onJump.mockReset()
})

describe("VersionList", () => {
  it("lists the key versions with the proposed one checked", () => {
    renderList()
    const versions = screen.getAllByRole("radio").map((r) => (r as HTMLInputElement).value)
    expect(versions).toEqual(["10.0.1", "10.2.0", "10.3.0", "10.4.0"])
    expect(radio("10.3.0")).toBeChecked()
    expect(radio("10.0.1")).not.toBeChecked()
    expect(within(rowOf("10.0.1")).getByText("Current")).toBeDefined()
    expect(within(rowOf("10.3.0")).getByText("Proposed")).toBeDefined()
    expect(within(rowOf("10.2.0")).getByText("1 medium")).toBeDefined()
    expect(within(rowOf("10.2.0")).getByText("2 years")).toBeDefined()
  })

  it("scales each bar to the pin's worst count", () => {
    renderList()
    const bar = (version: string) => rowOf(version).querySelector("[data-bar]") as HTMLElement
    expect(bar("10.0.1").getAttribute("aria-hidden")).toBe("true")
    expect((bar("10.0.1").firstElementChild as HTMLElement).style.width).toBe("100%")
    expect((bar("10.2.0").firstElementChild as HTMLElement).style.width).toBe("50%")
    expect(bar("10.3.0").firstElementChild).toBeNull()
  })

  it("adds every version of the line on Show all and folds back", () => {
    renderList()
    const more = screen.getByRole("button", { name: "Show all 6 newer versions" })
    expect(more).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(more)
    expect(screen.getAllByRole("radio").map((r) => (r as HTMLInputElement).value)).toEqual(["10.0.1", "10.2.0", "10.3.0", "10.3.1", "10.3.2", "10.3.3", "10.4.0"])
    const fold = screen.getByRole("button", { name: "Key versions only" })
    expect(fold).toHaveAttribute("aria-expanded", "true")
    fireEvent.click(fold)
    expect(screen.queryByRole("radio", { name: /^10\.3\.1\b/ })).toBeNull()
  })

  it("puts the jump under its own heading", () => {
    renderList({ jump: JUMP })
    const heading = screen.getByRole("heading", { name: "Outside major 10" })
    const block = heading.parentElement as HTMLElement
    expect(within(block).getByText("11.0.0")).toBeDefined()
    expect(screen.queryByRole("radio", { name: /^11\.0\.0\b/ })).toBeNull()
    fireEvent.click(within(block).getByRole("button", { name: "Jump Pillow to 11.0.0" }))
    expect(onJump).toHaveBeenCalledTimes(1)
  })

  it("disables a blocked version and names its block", () => {
    renderList()
    fireEvent.click(screen.getByRole("button", { name: "Show all 6 newer versions" }))
    expect(radio("10.3.2")).toBeDisabled()
    expect(within(rowOf("10.3.2")).getByText("Yanked")).toBeDefined()
    fireEvent.click(radio("10.3.2"))
    expect(onChoose).not.toHaveBeenCalled()
  })

  it("marks a version past the bound Not analysed and keeps it selectable", () => {
    renderList()
    fireEvent.click(screen.getByRole("button", { name: "Show all 6 newer versions" }))
    expect(within(rowOf("10.3.3")).getByText("Not analysed")).toBeDefined()
    expect(radio("10.3.3")).toBeEnabled()
    fireEvent.click(radio("10.3.3"))
    expect(onChoose).toHaveBeenCalledWith("10.3.3")
  })

  it("names a version's CVE ids, as many as fit its column, then how many more", () => {
    const options: VersionOption[] = [
      { ...OPTIONS[0], cves: ["GHSA-2fx7-6rpj-5w4c", "GHSA-qwcr-r2fm-qrc7", "CVE-2025-48916", "CVE-2024-29041"] },
      { ...OPTIONS[1], cves: ["CVE-2024-29041", "CVE-2024-43796", "CVE-2023-26159"] },
      { ...OPTIONS[2], cves: ["GHSA-2fx7-6rpj-5w4c", "CVE-2025-48916"] },
      { ...OPTIONS[6], cves: [] },
    ]
    render(<VersionList pin="Pillow" options={options} chosen="10.3.0" onChoose={onChoose} />)
    const shown = (version: string) => rowOf(version).querySelector("[data-cve-ids]")
    expect(shown("10.0.1")).toHaveTextContent(/^GHSA-2fx7-6rpj-5w4c\s*\+3$/)
    expect(shown("10.2.0")).toHaveTextContent(/^CVE-2024-29041\s*CVE-2024-43796\s*\+1$/)
    expect(shown("10.3.0")).toHaveTextContent(/^GHSA-2fx7-6rpj-5w4c\s*CVE-2025-48916$/)
    expect(shown("10.4.0")).toBeNull()
    expect(radio("10.0.1")).toHaveAccessibleName("10.0.1, 1 high 1 medium, GHSA-2fx7-6rpj-5w4c and 3 more, no date, Current")
    expect(radio("10.2.0")).toHaveAccessibleName("10.2.0, 1 medium, CVE-2024-29041 CVE-2024-43796 and 1 more, 2 years")
  })

  it("is a radio group named by its pin", () => {
    renderList()
    const group = screen.getByRole("radiogroup", { name: "Version of Pillow" })
    fireEvent.click(within(group).getByRole("radio", { name: /^10\.2\.0\b/ }))
    expect(onChoose).toHaveBeenCalledWith("10.2.0")
  })
})
