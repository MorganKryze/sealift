import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { Audit } from "@/import/api/queries"
import { dayWords } from "@/lib/signals"

import { auditCsv, carriedLabel, carriedWords, csvCell, seenStamps, shortFact, type Carried, type CarriedSignal } from "./audit-csv"

// Los Angeles sits west of UTC, so a time early in a UTC day falls on the day before.
vi.hoisted(() => {
  ;(globalThis as unknown as { process: { env: Record<string, string> } }).process.env.TZ = "America/Los_Angeles"
})

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] })
  vi.setSystemTime(new Date("2026-11-30T18:00:00Z"))
})

afterEach(() => {
  vi.useRealTimers()
})

type Row = Audit["imports"][number]

const ID = "20261126T094100Z-e0000001"
const REASON = "We only parse spreadsheets our own export writes."

function row(over: Partial<Row> = {}): Row {
  return {
    id: ID, importer: "lea.martin", createdAt: "2026-11-26T09:41:00Z", outcome: "complete", ecosystem: "npm", file: "web-portal-2026-11-25.tar.gz",
    crossing: { project: "web-portal", sealedAt: "2026-11-25T08:00:00Z", packages: 1284 },
    packages: { inNexus: 1284, total: 1284 },
    review: {
      state: "kept",
      figures: { updated: 17, cvesBefore: [1, 10, 11, 3, 2], cvesAfter: [0, 1, 1, 0, 1], carried: 1, jumps: 2 },
      signalsChecked: true,
      carried: [
        { kind: "cve", subject: "xlsx@0.18.5", ids: ["CVE-2023-30533"], reason: REASON },
        { kind: "jump", subject: "React 19", moves: 2, reason: "The new router needs React 19." },
      ],
    },
    ...over,
  }
}

const audit = (imports: Row[]): Audit => ({ from: "2026-11-01T07:00:00.000Z", to: "2026-12-01T08:00:00.000Z", imports, more: 0, damaged: 0, total: imports.length })

const csv = (imports: Row[]) => auditCsv({ instance: "sealift", month: "2026-11", audit: audit(imports), origin: "https://import.example", timeZone: "America/Los_Angeles" })

/** Reads RFC 4180 text into rows of cells, each with whether it was quoted. */
function parse(text: string): { value: string; quoted: boolean }[][] {
  const rows: { value: string; quoted: boolean }[][] = []
  let cells: { value: string; quoted: boolean }[] = []
  let i = text.startsWith("\uFEFF") ? 1 : 0
  while (i < text.length) {
    let value = ""
    let quoted = false
    if (text[i] === '"') {
      quoted = true
      i++
      for (;;) {
        if (text[i] === '"' && text[i + 1] === '"') {
          value += '"'
          i += 2
        } else if (text[i] === '"') {
          i++
          break
        } else {
          value += text[i++]
        }
      }
    } else {
      while (i < text.length && text[i] !== "," && text[i] !== "\r") value += text[i++]
    }
    cells.push({ value, quoted })
    if (text[i] === ",") {
      i++
    } else {
      rows.push(cells)
      cells = []
      i += 2
    }
  }
  return rows
}

const HEADER = [
  "Crossing", "Report", "Ecosystem", "Packages", "Importer", "Result", "Created", "Time zone",
  "Critical before", "Critical after", "High before", "High after", "Medium before", "Medium after", "Low before", "Low after", "Unknown before", "Unknown after",
  "Carried with a reason",
]

describe("auditCsv", () => {
  it("writes a header, a row per import and a total with the screen's figures", () => {
    const failed = row({ id: "20261125T150000Z-e0000002", importer: "karim.benali", outcome: "incomplete", crossing: { project: "admin-console", sealedAt: "2026-11-24T08:00:00Z", packages: 860 }, packages: { inNexus: 857, total: 860 } })
    const rows = parse(csv([row(), failed]).text).map((r) => r.map((c) => c.value))
    expect(rows[0]).toEqual(HEADER)
    expect(rows).toHaveLength(4)
    expect(rows[1].slice(0, 6)).toEqual(["web-portal · 26 Nov", `https://import.example/reports/lea.martin/${ID}`, "npm", "1284", "lea.martin", "In Nexus"])
    expect(rows[2][5]).toBe("Failed, 3 not in Nexus")
    expect(rows[3].slice(0, 6)).toEqual(["November 2026 total", "", "", "1284", "1", "1 import counted; 1 import not counted"])
    expect(rows[3].slice(8, 18)).toEqual(["1", "0", "10", "1", "11", "1", "3", "0", "2", "1"])
    expect(rows[3][18]).toBe("1 known CVE, 2 major jumps")
  })

  it("says how many carried items the audit left out of a row and of the total", () => {
    const capped = row({ review: { ...row().review, carriedMore: 70 } })
    const rows = parse(csv([capped]).text).map((r) => r.map((c) => c.value))
    expect(rows[1][18]).toMatch(/\nand 70 more, listed on the report$/)
    expect(rows[2][18]).toBe("1 known CVE, 2 major jumps, and 70 more carried items")
  })

  it("counts in the total the imports left out past the newest and the records it could not read", () => {
    const text = auditCsv({ instance: "sealift", month: "2026-11", audit: { ...audit([row()]), more: 1234, damaged: 2 }, origin: "", timeZone: "UTC" }).text
    const total = parse(text).map((r) => r.map((c) => c.value))[2]
    expect(total[5]).toBe("1 import counted; 0 imports not counted; 1,234 more imports left out; 2 records could not be read")
  })

  it("starts the text with the UTF-8 byte order mark", () => {
    expect(csv([row()]).text.startsWith("\uFEFF")).toBe(true)
  })

  it("names the file for the instance and the month", () => {
    expect(csv([]).name).toBe("sealift-audit-2026-11.csv")
    expect(auditCsv({ instance: "Acme Import / prod", month: "2026-02", audit: audit([]), origin: "", timeZone: "UTC" }).name).toBe("Acme-Import-prod-audit-2026-02.csv")
  })

  it("gives the header and a total of 0 for an empty month", () => {
    const rows = parse(csv([]).text).map((r) => r.map((c) => c.value))
    expect(rows).toEqual([HEADER, ["November 2026 total", "", "", "0", "0", "0 imports counted; 0 imports not counted", "", "America/Los_Angeles", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]])
  })

  it("carries all five severities, each carried reason, the report's address and the time zone", () => {
    const [, first] = parse(csv([row()]).text).map((r) => r.map((c) => c.value))
    expect(first[1]).toBe(`https://import.example/reports/lea.martin/${ID}`)
    expect(first[6]).toBe("2026-11-26T01:41:00-08:00")
    expect(first[7]).toBe("America/Los_Angeles")
    expect(first.slice(8, 18)).toEqual(["1", "0", "10", "1", "11", "1", "3", "0", "2", "1"])
    expect(first[18]).toBe(`1 known CVE in xlsx@0.18.5 (CVE-2023-30533): ${REASON}\n2 major jumps in React 19: The new router needs React 19.`)
  })

  it("guards every text cell against formulas", () => {
    for (const lead of ["=", "+", "-", "@", "\t", "\r"]) {
      expect(csvCell(`${lead}SUM(A1)`)).toBe(`"'${lead}SUM(A1)"`)
    }
    const text = csv([
      row({ importer: "=cmd|' /C calc'!A0", crossing: { project: "+web", sealedAt: "2026-11-25T08:00:00Z", packages: 1 }, review: { state: "kept", carried: [{ kind: "yanked", subject: "@scope/x@1.0.0", reason: "-2+3" }] } }),
      row({ id: "20261120T094100Z-e0000003", importer: "@admin", crossing: undefined, file: "-rf.tar.gz" }),
      row({ id: "20261119T094100Z-e0000004", importer: "\tlea", crossing: undefined, file: "\rweb.tar.gz" }),
    ]).text
    for (const cells of parse(text).slice(1)) {
      for (const { value, quoted } of cells) {
        if (quoted) expect(value).not.toMatch(/^[=+\-@\t\r]/)
      }
    }
    expect(text).toContain(`"'=cmd|' /C calc'!A0"`)
    expect(text).toContain(`"'@admin"`)
    expect(text).toContain(`"'-rf.tar.gz"`)
    expect(text).toContain(`"'\tlea"`)
    expect(text).toContain(`"'\rweb.tar.gz"`)
  })

  it("quotes a reason with a comma, a quote and a line break", () => {
    expect(csvCell('Fixed upstream, "soon"\nsee #12')).toBe('"Fixed upstream, ""soon""\nsee #12"')
    const text = csv([row({ review: { state: "kept", signalsChecked: true, carried: [{ kind: "jump", subject: "zod", moves: 1, reason: 'Schemas, "ours"\nonly' }] } })]).text
    expect(parse(text)[1][18].value).toBe('1 major jump in zod: Schemas, "ours"\nonly')
  })

  it("leaves numbers as numbers", () => {
    expect(csvCell(1284)).toBe("1284")
    expect(csvCell(0)).toBe("0")
    const [, first, total] = parse(csv([row()]).text)
    for (const cells of [first, total]) {
      expect(cells[3].quoted).toBe(false)
      for (const c of cells.slice(8, 18)) expect(c).toMatchObject({ quoted: false, value: expect.stringMatching(/^\d+$/) })
    }
  })
})

const PEER_REASON = "Runs on react 19 in our tests."
const peerItem = (subject = "react-beautiful-dnd@13.1.1") => ({
  kind: "peer" as const, subject, reason: PEER_REASON,
  peer: { name: "react", range: "^16.8.5 || ^17.0.0 || ^18.0.0", projectVersion: "19.1.0" },
})

describe("a carried peer conflict", () => {
  it("counts a carried peer conflict among the row's items", () => {
    const one = row()
    one.review.carried = [...(one.review.carried ?? []), peerItem()]
    expect(carriedWords(one)).toBe("1 known CVE, 2 major jumps, 1 peer conflict")
    const two = row()
    two.review.carried = [peerItem(), peerItem("legacy-grid@2.0.0")]
    expect(carriedWords(two)).toBe("2 peer conflicts")
  })

  it("labels a peer conflict with its peer, range and the project's version", () => {
    expect(carriedLabel(peerItem())).toBe("peer conflict · react ^16.8.5 || ^17.0.0 || ^18.0.0, project 19.1.0")
    expect(carriedLabel({ kind: "peer", subject: "a@1.0.0", reason: "r" })).toBe("peer conflict")
    expect(carriedLabel({ kind: "jump", subject: "React 19", moves: 3, reason: "r" })).toBe("major jump · 3 packages")
    expect(carriedLabel({ kind: "yanked", subject: "idna@3.10", reason: "r" })).toBe("yanked release")
    expect(carriedLabel({ kind: "cve", subject: "xlsx@0.18.5", ids: ["CVE-2023-30533"], reason: "r" })).toBe("1 known CVE")
  })

  it("writes a carried peer conflict with its reason", () => {
    const r = row()
    r.review.carried = [peerItem()]
    const cells = parse(csv([r]).text)[1]
    expect(cells.at(-1)?.value).toBe(`Peer conflict in react-beautiful-dnd@13.1.1 (react ^16.8.5 || ^17.0.0 || ^18.0.0, project 19.1.0): ${PEER_REASON}`)
    expect(parse(csv([r]).text)[2].at(-1)?.value).toBe("1 peer conflict")
  })

  it("keeps a peer conflict inside the row's cap", () => {
    const r = row()
    const cves = Array.from({ length: 49 }, (_, i) => ({ kind: "cve" as const, subject: `dep-${i}@1.0.0`, ids: ["CVE-2026-0001"], reason: "kept" }))
    r.review.carried = [...cves, peerItem()]
    r.review.carriedMore = 3
    const lines = (parse(csv([r]).text)[1].at(-1)?.value ?? "").split("\n")
    expect(lines).toHaveLength(51)
    expect(lines[49]).toBe(`Peer conflict in react-beautiful-dnd@13.1.1 (react ^16.8.5 || ^17.0.0 || ^18.0.0, project 19.1.0): ${PEER_REASON}`)
    expect(lines[50]).toBe("and 3 more, listed on the report")
    expect(carriedWords(r)).toBe("49 known CVEs, 1 peer conflict, and 3 more carried items")
  })
})

describe("a dependency not in the archive", () => {
  const LEFT_OUT = "Published on the vendor's CDN only."
  const leftOut = (subject = "xlsx@0.20.3") => ({ kind: "missing" as const, subject, reason: LEFT_OUT })

  it("words a left-out dependency in the row and writes its reason in the CSV", () => {
    const one = row()
    one.review.carried = [...(one.review.carried ?? []), leftOut()]
    expect(carriedWords(one)).toBe("1 known CVE, 2 major jumps, 1 dependency not in the archive")
    const two = row()
    two.review.carried = [leftOut(), leftOut("@acme/pdf-kit@4.2.0")]
    expect(carriedWords(two)).toBe("2 dependencies not in the archive")
    expect(carriedLabel(leftOut())).toBe("1 dependency not in the archive")
    const r = row()
    r.review.carried = [leftOut()]
    const rows = parse(csv([r]).text)
    expect(rows[1].at(-1)?.value).toBe(`xlsx@0.20.3 not in the archive: ${LEFT_OUT}`)
    expect(rows[2].at(-1)?.value).toBe("1 dependency not in the archive")
  })
})

describe("signals and pins", () => {
  const SIGNAL = "Attested from the same repository and workflow as 1.12.1."
  const PIN = "Held at the version the earlier account published."
  const npm = { kind: "registry", host: "registry.npmjs.org" }
  const FACTS: Carried["facts"] & object = [
    { kind: "provenance-gone", seen: "2026-12-01", source: npm, fact: { attested: false } },
    { kind: "new-publisher", seen: "2026-12-01", source: npm, fact: { account: "fui-release" } },
  ]
  const signal = (subject: string, signals?: number, facts?: Carried["facts"]) => ({ kind: "signal" as const, subject, ...(signals ? { signals } : {}), ...(facts ? { facts } : {}), reason: SIGNAL })
  const pin = (from?: string) => ({ kind: "pin" as const, subject: "colord@2.9.3", ...(from ? { from } : {}), reason: PIN })

  it("words each kind's fact in short", () => {
    const at = (kind: CarriedSignal["kind"], fact: CarriedSignal["fact"]): CarriedSignal => ({ kind, seen: "2026-12-01", source: npm, fact })
    expect(shortFact(at("new-publisher", { account: "fui-release" }))).toBe("by fui-release")
    expect(shortFact(at("new-publisher", { account: "zi-release", role: "Owner" }))).toBe("Owner zi-release added")
    expect(shortFact(at("new-publisher", { account: "zi-release", role: "Owner", others: 2 }))).toBe("Owner zi-release and 2 other roles added")
    expect(shortFact(at("provenance-gone", { attested: false }))).toBe("no attestation")
    expect(shortFact(at("provenance-gone", {}))).toBe("no attestation")
    expect(shortFact(at("provenance-gone", { attested: true, repository: "github.com/fork/chokidar" }))).toBe("built from github.com/fork/chokidar")
    expect(shortFact(at("provenance-gone", { attested: true }))).toBe("built from another repository")
    expect(shortFact(at("look-alike", { like: "chokidar-cli" }))).toBe("like chokidar-cli")
    expect(shortFact(at("new-package", { created: "2026-11-25T08:00:00Z" }))).toBe(`created ${dayWords("2026-11-25T08:00:00Z")}`)
    expect(shortFact(at("new-package", {}))).toBe("")
    expect(shortFact(at("install-script", { script: "postinstall" }))).toBe("postinstall added")
    expect(seenStamps([at("look-alike", {}), { ...at("new-package", {}), source: { kind: "popular", list: "2026-11-30 sha256:aa" } }, at("install-script", {})], "npm")).toEqual([
      `seen ${dayWords("2026-12-01")} · npm registry`,
      `seen ${dayWords("2026-12-01")} · npm downloads, ${dayWords("2026-11-30")}`,
    ])
  })

  it("words signals in the row and writes their reasons in the CSV", () => {
    const r = row()
    r.review.carried = [signal("@floating-ui/dom@1.7.4", 2, FACTS), signal("axios@1.12.2", 1), pin("2.9.4")]
    expect(carriedWords(r)).toBe("3 signals, 1 pin")
    expect(carriedLabel(signal("axios@1.12.2", 1))).toBe("1 signal")
    expect(carriedLabel(signal("axios@1.12.2", 2))).toBe("2 signals")
    expect(carriedLabel(signal("axios@1.12.2"))).toBe("1 signal")
    expect(carriedLabel(pin("2.9.4"))).toBe("pin · the resolve would have taken 2.9.4")
    expect(carriedLabel(pin())).toBe("pin")
    const rows = parse(csv([r]).text)
    expect(rows[1].at(-1)?.value).toBe(
      [
        `2 signals in @floating-ui/dom@1.7.4 (Provenance gone, no attestation, seen 2026-12-01 · npm registry; New publisher, by fui-release, seen 2026-12-01 · npm registry): ${SIGNAL}`,
        `1 signal in axios@1.12.2 (facts not recorded): ${SIGNAL}`,
        `colord@2.9.3 pinned instead of 2.9.4: ${PIN}`,
      ].join("\n"),
    )
    expect(rows[2].at(-1)?.value).toBe("3 signals, 1 pin")
  })

  it("names a yanked release as such and no other kind as yanked", () => {
    const yanked = { kind: "yanked" as const, subject: "colord@2.9.2", reason: "kept" }
    expect(carriedLabel(yanked)).toBe("yanked release")
    for (const item of [signal("a@1.0.0", 1), pin("1.0.0"), pin()]) expect(carriedLabel(item)).not.toMatch(/yanked/i)
    const r = row()
    r.review.carried = [yanked, signal("a@1.0.0", 1), pin("1.0.0")]
    const cell = parse(csv([r]).text)[1].at(-1)?.value ?? ""
    expect(cell.split("\n").filter((line) => /yanked/i.test(line))).toEqual(["Yanked release colord@2.9.2: kept"])
  })

  it("writes Signals not checked for an import sealed before signals, and counts it in the total", () => {
    const older = row()
    older.review.signalsChecked = undefined
    const rows = parse(csv([older, row({ id: "20261125T150000Z-e0000002" })]).text)
    expect(rows[1].at(-1)?.value.split("\n").at(-1)).toBe("Signals not checked")
    expect(rows[2].at(-1)?.value).not.toContain("Signals not checked")
    expect(rows[3].at(-1)?.value).toBe("2 known CVEs, 4 major jumps\n1 import not checked")
  })

  it("writes Signals not checked only for a record that kept a review or its figures", () => {
    const records: Row[] = [
      row({ outcome: "refused", packages: { inNexus: 0, total: 0 }, review: { state: "not-read" } }),
      row({ review: { state: "not-recorded" } }),
      row({ review: { state: "not-carried" } }),
      row({ outcome: "running", review: { state: "waiting" } }),
    ]
    const rows = parse(csv(records).text)
    expect(rows.slice(1, 5).map((r) => r.at(-1)?.value)).toEqual(["Not read", "Not recorded", "Not recorded", "Not recorded"])
  })

  it("counts an import whose signals were not checked only when the month counts it", () => {
    const failed = row({ outcome: "incomplete", packages: { inNexus: 1283, total: 1284 } })
    failed.review.signalsChecked = undefined
    const rows = parse(csv([failed, row({ id: "20261125T150000Z-e0000002" })]).text)
    expect(rows[1].at(-1)?.value.split("\n").at(-1)).toBe("Signals not checked")
    expect(rows[3].at(-1)?.value).toBe("1 known CVE, 2 major jumps")
  })

  it("words a pip row's signals with PyPI and writes every date as YYYY-MM-DD", () => {
    const r = row({ ecosystem: "pip" })
    r.review.carried = [
      signal("reqeusts@2.32.0", 2, [
        { kind: "look-alike", seen: "2026-11-27", source: { kind: "popular", list: "2026-11-20 sha256:aa" }, fact: { like: "requests" } },
        { kind: "new-package", seen: "2026-11-27", source: { kind: "registry", host: "pypi.org" }, fact: { created: "2026-11-26T03:00:00Z" } },
      ]),
      signal("left-pad@1.3.0", 1, [{ kind: "look-alike", seen: "2026-11-27", source: { kind: "project", project: "web-portal", crossing: "2026-11-20" }, fact: { like: "leftpad" } }]),
    ]
    expect(parse(csv([r]).text)[1].at(-1)?.value).toBe(
      [
        `2 signals in reqeusts@2.32.0 (Look-alike name, like requests, seen 2026-11-27 · PyPI downloads, 2026-11-20; New package, created 2026-11-26, seen 2026-11-27 · PyPI): ${SIGNAL}`,
        `1 signal in left-pad@1.3.0 (Look-alike name, like leftpad, seen 2026-11-27 · web-portal, 2026-11-20): ${SIGNAL}`,
      ].join("\n"),
    )
  })
})
