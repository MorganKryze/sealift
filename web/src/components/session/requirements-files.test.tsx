import { fireEvent, render, screen, within } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { RequirementsFiles, type RequirementsInfo } from "@/components/session/requirements-files"

type Pin = RequirementsInfo["files"][number]["pins"][number]

const HASH_A = "be48f6eb841b1e6c63c35bd23f4ab6ea60be5ec7801307b3b187af93f4cd4046"
const HASH_B = "101c9dccad95530790004672837b39ed7a1ddfb6cbc25ee7165111fe50dfe3f4"

// A pin moved from one version to another, written on one line, or with its hashes when it carried them.
function pin(name: string, line: number, from: string, to: string, more: Partial<Pin> = {}): Pin {
  const hashed = more.hashes === "rewritten" || more.hashes === "partial"
  return {
    name,
    line,
    from,
    to,
    before: [`${name}==${from}`],
    after: hashed ? [`${name}==${to} \\`, `    --hash=sha256:${HASH_A} \\`, `    --hash=sha256:${HASH_B}`] : [`${name}==${to}`],
    ...more,
  }
}
const file = (name: string, pins: Pin[]) => ({ name, sha256: "d".repeat(64), pins })
const many = (n: number, start = 1) => Array.from({ length: n }, (_, i) => pin(`lib-${String(start + i).padStart(3, "0")}`, start + i, "1.0.0", "1.0.1"))

// Today at 14:02 where the test runs, so the header reads the same in any time zone.
function todayAt(hours: number, minutes: number) {
  const at = new Date()
  at.setHours(hours, minutes, 0, 0)
  return at.toISOString()
}

function info(files: RequirementsInfo["files"], more: Partial<RequirementsInfo> = {}): RequirementsInfo {
  return { files, unchanged: 0, inArchive: true, readAt: todayAt(14, 2), ...more }
}

const renderFiles = (value: RequirementsInfo, projectId = "billing-api", exportId = "20261126T092000Z") =>
  render(<RequirementsFiles projectId={projectId} exportId={exportId} info={value} />)
const block = () => screen.getByRole("region", { name: "Update your requirements files" })
const fileToggle = (name: string) => screen.getByRole("button", { name: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} `) })
const pinRows = (name: string) => within(screen.getByRole("region", { name: `Changed pins in ${name}` })).getAllByRole("row").filter((row) => row.querySelector("td"))

describe("RequirementsFiles", () => {
  it("counts pins changed in files as read at Analyse", () => {
    renderFiles(
      info([
        file("requirements.txt", [pin("Django", 7, "4.2.11", "4.2.16"), pin("gunicorn", 16, "22.0.0", "23.0.0", { major: true }), pin("requests", 40, "2.25.0", "2.32.3")]),
        file("requirements-dev.txt", [pin("pytest", 3, "7.4.4", "8.3.4", { major: true })]),
      ]),
    )
    expect(within(block()).getByText(/as read at Analyse/).closest("p")).toHaveTextContent(/^4 pins changed in 2 files · as read at Analyse today, 14:02$/)
    expect(fileToggle("requirements.txt")).toHaveTextContent(/requirements\.txt\s*3 pins changed/)
    expect(fileToggle("requirements-dev.txt")).toHaveTextContent(/requirements-dev\.txt\s*1 pin changed/)
    const gunicorn = pinRows("requirements.txt")[1]
    expect(gunicorn).toHaveTextContent(/^16gunicorn/)
    expect(gunicorn.querySelector("[data-version-change]")?.textContent).toMatch(/22\.0\.0\s*to\s*23\.0\.0/)
    expect(within(gunicorn).getByText("Major jump")).toBeInTheDocument()
    // One info button for the term, at its first place.
    expect(screen.getAllByText("Major jump")).toHaveLength(2)
    expect(screen.getAllByRole("button", { name: "What a major jump is" })).toHaveLength(1)
  })

  it("opens changed files by default up to 15 changed pins", () => {
    const first = renderFiles(info([file("requirements.txt", many(9)), file("constraints.txt", many(6, 20))]))
    expect(fileToggle("requirements.txt")).toHaveAttribute("aria-expanded", "true")
    expect(fileToggle("constraints.txt")).toHaveAttribute("aria-expanded", "true")
    first.unmount()

    renderFiles(info([file("requirements.txt", [pin("Django", 7, "4.2.11", "4.2.16", { hashes: "rewritten" }), ...many(9, 20)]), file("constraints.txt", many(6, 40))]))
    expect(fileToggle("requirements.txt")).toHaveAttribute("aria-expanded", "true")
    expect(fileToggle("constraints.txt")).toHaveAttribute("aria-expanded", "false")
    expect(screen.queryByRole("region", { name: "Changed pins in constraints.txt" })).toBeNull()
    fireEvent.click(fileToggle("constraints.txt"))
    expect(pinRows("constraints.txt")).toHaveLength(6)

    // Each pin opens on its lines as the new file writes them, numbered in it.
    const written = screen.getByRole("button", { name: "Line 7 as written" })
    expect(written).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(written)
    expect(written).toHaveAttribute("aria-expanded", "true")
    const lines = document.getElementById(written.getAttribute("aria-controls") ?? "") as HTMLElement
    expect([...lines.querySelectorAll("li")].map((li) => li.textContent)).toEqual([`7Django==4.2.16 \\`, `8    --hash=sha256:${HASH_A} \\`, `9    --hash=sha256:${HASH_B}`])
    // A 64-hex line wraps at any character rather than being cut.
    expect(within(lines).getByText(new RegExp(HASH_A))).toHaveClass("[overflow-wrap:anywhere]")
  })

  it("numbers a pin's lines in the new file after an earlier pin moved them", () => {
    renderFiles(info([file("requirements.txt", [pin("Django", 3, "4.2.11", "4.2.16", { hashes: "rewritten" }), pin("requests", 10, "2.25.0", "2.32.3", { hashes: "rewritten" })])]))
    const row = pinRows("requirements.txt")[1]
    expect(row).toHaveTextContent(/^10requests/)
    const written = screen.getByRole("button", { name: "Line 10 as written" })
    fireEvent.click(written)
    const lines = document.getElementById(written.getAttribute("aria-controls") ?? "") as HTMLElement
    // Django's one line became three, so requests starts two lines further down.
    expect([...lines.querySelectorAll("li")].map((li) => li.textContent)).toEqual([`12requests==2.32.3 \\`, `13    --hash=sha256:${HASH_A} \\`, `14    --hash=sha256:${HASH_B}`])
  })

  it("counts a constraints file's changes as constraints", () => {
    renderFiles(info([file("requirements.txt", [pin("Django", 7, "4.2.11", "4.2.16")]), { ...file("constraints.txt", [pin("certifi", 2, "2024.2.2", "2024.8.30"), pin("idna", 3, "3.6", "3.7")]), constraints: true }]))
    expect(fileToggle("constraints.txt")).toHaveTextContent(/constraints\.txt\s*2 constraints changed/)
    expect(fileToggle("requirements.txt")).toHaveTextContent(/requirements\.txt\s*1 pin changed/)
    expect(within(block()).getByText(/as read at Analyse/).closest("p")).toHaveTextContent(/^3 pins changed in 2 files/)
  })

  it("shows 10 changed pins then Show all", () => {
    renderFiles(info([file("requirements.txt", many(12))]))
    expect(pinRows("requirements.txt")).toHaveLength(10)
    const all = screen.getByRole("button", { name: "Show all 12 changed pins" })
    expect(all).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(all)
    expect(pinRows("requirements.txt")).toHaveLength(12)
    expect(all).toHaveAttribute("aria-expanded", "true")
  })

  it("breaks a long file name at its separators and lets the chip follow the text", () => {
    renderFiles(info([file("requirements-claims-risk.txt", [pin("Django", 7, "4.2.11", "4.2.16", { hashes: "rewritten" })])]))
    const toggle = fileToggle("requirements-claims-risk.txt")
    const name = within(toggle).getByText((_, el) => el?.textContent === "requirements-claims-risk.txt" && el.classList.contains("font-mono"))
    expect(name.querySelectorAll("wbr")).toHaveLength(3)
    expect(name.parentElement?.contains(within(toggle).getByText("rewritten"))).toBe(true)
  })

  it("marks --hash rewritten and --hash dropped per file", () => {
    renderFiles(
      info([
        file("requirements.txt", [pin("Django", 7, "4.2.11", "4.2.16", { hashes: "rewritten" }), pin("certifi", 12, "2024.2.2", "2024.8.30", { hashes: "partial" })]),
        file("requirements-ml.txt", [pin("numpy", 4, "1.26.4", "2.1.3", { hashes: "dropped", major: true, after: ["numpy==2.1.3"] }), pin("orjson", 9, "3.9.10", "3.9.15", { hashes: "dropped", after: ["orjson==3.9.15"] })]),
        file("constraints.txt", [pin("urllib3", 2, "2.2.1", "2.2.3")]),
      ]),
    )
    expect(fileToggle("requirements.txt")).toHaveTextContent("--hash rewritten")
    expect(fileToggle("requirements-ml.txt")).toHaveTextContent("--hash dropped")
    expect(fileToggle("requirements-ml.txt")).not.toHaveTextContent("--hash rewritten")
    expect(fileToggle("constraints.txt")).not.toHaveTextContent("--hash")
    expect(screen.getByRole("heading", { name: "Update your requirements files" }).parentElement).toHaveTextContent(/^Update your requirements files--hash dropped in 1 file$/)
    const ml = screen.getByRole("region", { name: "Changed pins in requirements-ml.txt" })
    expect(ml).toHaveTextContent("--hash dropped on 2 pins: the index listed no sha256 sealift could write for their new version.")
    expect(ml).toHaveTextContent("pip installs a file with hashes only when every pin has them, so add their hashes before you install.")
    const kept = screen.getByRole("region", { name: "Changed pins in requirements.txt" })
    expect(kept).toHaveTextContent("On 1 pin, --hash leaves out a file the index listed with no sha256.")
    expect(kept).not.toHaveTextContent("--hash dropped")
  })

  it("marks a file whose hashes leave a file out as rewritten", () => {
    renderFiles(info([file("requirements.txt", [pin("certifi", 12, "2024.2.2", "2024.8.30", { hashes: "partial" })])]))
    expect(fileToggle("requirements.txt")).toHaveTextContent("--hash rewritten")
    expect(screen.getByRole("region", { name: "Changed pins in requirements.txt" })).toHaveTextContent("On 1 pin, --hash leaves out a file the index listed with no sha256.")
  })

  it("says the files are not in the archive past its bound", () => {
    renderFiles(info([file("requirements.txt", many(2))], { inArchive: false }))
    expect(block()).toHaveTextContent("These files are not in the archive: they pass its 32 files or 4 MiB, or break a rule the import checks. Carry them from here.")
    expect(within(block()).getByRole("link", { name: "Download requirements.txt" })).toBeInTheDocument()
    expect(within(block()).getByRole("link", { name: "Download 1 file" })).toBeInTheDocument()
  })

  it("reads the unchanged files on one line with nothing to download", () => {
    const alone = renderFiles(info([], { unchanged: 3 }))
    expect(screen.getByText(/requirements files unchanged$/).closest("p")).toHaveTextContent(/^3 requirements files unchanged$/)
    expect(screen.queryByRole("link")).toBeNull()
    expect(screen.queryByRole("region", { name: "Update your requirements files" })).toBeNull()
    alone.unmount()

    renderFiles(info([file("requirements.txt", many(1))], { unchanged: 1 }))
    const line = within(block()).getByText(/requirements file unchanged$/).closest("p") as HTMLElement
    expect(line).toHaveTextContent(/^1 requirements file unchanged$/)
    expect(line.closest("li")?.querySelector("a")).toBeNull()
  })

  it("links each file and all files to the export's routes", () => {
    renderFiles(info([file("requirements.txt", many(1)), file("requirements-dev.txt", many(1, 5))]), "billing api", "20261126T092000Z")
    const base = "/api/projects/billing%20api/exports/20261126T092000Z"
    const one = within(block()).getByRole("link", { name: "Download requirements-dev.txt" })
    expect(one).toHaveAttribute("href", `${base}/requirements/requirements-dev.txt`)
    expect(one).toHaveAttribute("download", "requirements-dev.txt")
    const all = within(block()).getByRole("link", { name: "Download 2 files" })
    expect(all).toHaveAttribute("href", `${base}/requirements.zip`)
    expect(all).toHaveTextContent(/^Download 2 files$/)
  })
})
