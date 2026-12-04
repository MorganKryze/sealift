import { fireEvent, render, screen, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { Signal } from "@/lib/signals"

import { SignalFacts } from "./signal-facts"

const registry = { kind: "registry", host: "registry.npmjs.org" }
const seen = "2026-12-01"

const newPublisher: Signal = {
  kind: "new-publisher",
  seen,
  source: registry,
  facts: {
    publisher: "mkoval-dev",
    published: "2026-11-30T08:00:00Z",
    earlier: [{ from: "3.0.0", to: "3.2.0", count: 37, firstDate: "2024-02-01", lastDate: "2026-10-01", publisher: "GitHub Actions" }],
    earlierCount: 1,
  },
}
const provenanceGone: Signal = {
  kind: "provenance-gone",
  seen,
  source: registry,
  facts: {
    attested: false,
    before: { version: "3.2.0", published: "2026-10-01T08:00:00Z", repository: "github.com/fast-equals/fast-equals-deep", workflow: ".github/workflows/release.yml", ref: "refs/tags/v3.2.0", builtBy: "GitHub Actions", logIndex: 148203311, statement: "9f2c".padEnd(64, "0") },
  },
}
const lookAlike: Signal = { kind: "look-alike", seen, source: { kind: "project", project: "web-portal", crossing: "2026-11-20" }, facts: { like: "react-dom", rule: "same once - . and _ are ignored" } }
const nearPopular: Signal = { kind: "look-alike", seen, source: { kind: "popular", list: "2026-11-30 sha256:0a1b" }, facts: { like: "eventsource-parser", edits: 1, rank: 212 } }
const newPackage: Signal = { kind: "new-package", seen, source: registry, facts: { created: "2026-11-27T08:00:00Z", versions: 1 } }
const installScript: Signal = { kind: "install-script", seen, source: registry, facts: { script: "postinstall", command: "node ./setup.js", previous: "2.0.3" } }

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] })
  vi.setSystemTime(new Date("2026-12-03T12:00:00Z"))
})

afterEach(() => vi.useRealTimers())

describe("SignalFacts", () => {
  it("shows each fact with its kind and source", () => {
    render(<SignalFacts signals={[newPublisher, provenanceGone, lookAlike, nearPopular, newPackage, installScript]} />)
    const items = within(screen.getByRole("list")).getAllByRole("listitem")
    expect(items).toHaveLength(6)
    expect(items[0]).toHaveTextContent(/^New publisher.*First version by mkoval-dev; the 37 versions before came from GitHub Actions\..*npm registry$/)
    expect(items[1]).toHaveTextContent(/^Provenance gone.*No attestation; 3\.2\.0 before it carried one\..*npm registry$/)
    expect(items[2]).toHaveTextContent(/^Look-alike name.*Same as react-dom once - \. and _ are ignored\..*web-portal, 20 Nov$/)
    expect(items[3]).toHaveTextContent(/^Look-alike name.*One letter from eventsource-parser, number 212 on the list\..*npm downloads, 30 Nov$/)
    expect(items[4]).toHaveTextContent(/^New package.*1 version in all: the package was created with it\..*npm registry$/)
    expect(items[5]).toHaveTextContent(/^Install script.*Adds a postinstall script; 2\.0\.3 had none\..*npm registry$/)
    for (const item of items) expect(item.querySelector("svg")).not.toBeNull()
  })

  it("opens the last attestation and the script in place", () => {
    render(<SignalFacts signals={[provenanceGone, installScript]} />)
    const attestation = screen.getByRole("button", { name: "Last attestation" })
    expect(attestation).toHaveAttribute("aria-expanded", "false")
    expect(screen.queryByText("148203311")).toBeNull()
    fireEvent.click(attestation)
    expect(attestation).toHaveAttribute("aria-expanded", "true")
    expect(screen.getByText("148203311")).toBeInTheDocument()
    expect(screen.getByText("refs/tags/v3.2.0")).toBeInTheDocument()
    expect(screen.getByText("github.com/fast-equals/fast-equals-deep")).toBeInTheDocument()
    const script = screen.getByRole("button", { name: "Script" })
    fireEvent.click(script)
    expect(script).toHaveAttribute("aria-expanded", "true")
    expect(screen.getByText("node ./setup.js")).toBeInTheDocument()
  })

  it("writes the publisher once", () => {
    const { rerender } = render(<SignalFacts signals={[newPublisher]} publisherShown />)
    expect(screen.queryByText(/mkoval-dev/)).toBeNull()
    expect(screen.getByRole("listitem")).toHaveTextContent("First version by this account; the 37 versions before came from GitHub Actions.")
    rerender(<SignalFacts signals={[newPublisher]} />)
    expect(screen.getAllByText(/mkoval-dev/)).toHaveLength(1)
  })

  it("renders a registry text as text", () => {
    const hostile: Signal = { ...installScript, facts: { script: "install", command: "<img src=x onerror=alert(1)>", previous: "1.0.0" } }
    const { container } = render(<SignalFacts signals={[hostile]} />)
    fireEvent.click(screen.getByRole("button", { name: "Script" }))
    expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeInTheDocument()
    expect(container.querySelector("img")).toBeNull()
    expect(screen.getByRole("listitem")).toHaveTextContent("Adds an install script; 1.0.0 had none.")
  })

  it("defines the terms it is given only", () => {
    const { rerender } = render(<SignalFacts signals={[provenanceGone, installScript]} />)
    expect(screen.getByRole("button", { name: "What provenance and an attestation are" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "What an install script is" })).toBeInTheDocument()
    rerender(<SignalFacts signals={[provenanceGone, installScript]} terms={["install-script"]} />)
    expect(screen.queryByRole("button", { name: "What provenance and an attestation are" })).toBeNull()
    expect(screen.getByRole("button", { name: "What an install script is" })).toBeInTheDocument()
  })
})
