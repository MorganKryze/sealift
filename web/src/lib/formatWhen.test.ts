import { describe, expect, it } from "vitest"

import { formatWhen } from "./utils"

describe("formatWhen", () => {
  it("reads the time on a 24 hour clock, as the report does", () => {
    const late = new Date()
    late.setHours(23, 3, 0, 0)
    expect(formatWhen(late.toISOString())).toBe("today, 23:03")
  })
})
