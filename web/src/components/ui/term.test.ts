import { describe, expect, it } from "vitest"

import { TERMS, termSide } from "./term"

describe("the signal terms", () => {
  it("defines provenance with attestation, install script, source distribution, wheel and signals", () => {
    const words = (id: keyof typeof TERMS) => {
      const text = TERMS[id].text
      return typeof text === "function" ? text("Offline") : typeof text === "string" ? text : text.map((d) => `${d.term}: ${d.text}`).join(" ")
    }
    expect(TERMS.provenance.name).toBe("What provenance and an attestation are")
    expect(words("provenance")).toMatch(/^Provenance: .*repository and workflow.* Attestation: /)
    expect(TERMS["install-script"].name).toBe("What an install script is")
    expect(words("install-script")).toMatch(/runs .* Offline machine/)
    expect(TERMS.sdist.name).toBe("What a source distribution and a wheel are")
    expect(words("sdist")).toMatch(/^Source distribution: .* Wheel: /)
    expect(words("wheel")).toMatch(/^A wheel is a package built ahead/)
    expect(TERMS.signals.name).toBe("What signals are")
    expect(words("signals")).toMatch(/New publisher, Provenance gone, Look-alike name, New package and Install script/)
  })
})

describe("termSide", () => {
  it("opens above a head term when the room above holds it, so the first row stays visible", () => {
    expect(termSide("above", { top: 400, bottom: 432 }, 900)).toBe("above")
  })

  it("falls back below when the room above is too short", () => {
    expect(termSide("above", { top: 80, bottom: 112 }, 900)).toBe("below")
  })

  it("opens above a term near the window's foot", () => {
    expect(termSide("below", { top: 800, bottom: 832 }, 900)).toBe("above")
    expect(termSide("below", { top: 300, bottom: 332 }, 900)).toBe("below")
  })
})
