import { describe, expect, it } from "vitest"

import type { PipAnalysisResult, PipPackage } from "@/lib/pipReview"
import { pinGroups, pipCveTotals, pipGroups, pipNeededReasons, pipReasonsToSend, pipWaiting, ranked, sameLine } from "@/lib/pipReview"

const target = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
const wheel = (name: string, version: string) => ({ file: `${name}-${version}-py3-none-any.whl`, url: `https://files.example/${name}`, sha256: "a".repeat(64), size: 1000 })
const finding = (id: string, severity: string, fixedVersions: string[] = []) => ({ id, severity, fixedVersions })

function pkg(name: string, version: string, more: Partial<PipPackage> = {}): PipPackage {
  return { name, version, files: ["requirements.txt"], wheel: wheel(name, version), cves: [], ...more }
}
const previous = { projectId: "ledger", projectName: "ledger-service", exportId: "20261120T102000Z", analysisId: "20261120T101500Z", sealedAt: "2026-11-20T10:20:00Z" }

function resultOf(packages: PipPackage[], more: Partial<PipAnalysisResult> = {}): PipAnalysisResult {
  return { target, files: ["requirements.txt"], packages, blocking: [], warnings: [], previous, ...more }
}

// django jumps, ecdsa keeps a CVE no version fixes, requests is yanked, psycopg2 has no wheel, pillow
// changed its pin, attrs is new, jinja2 keeps a CVE a newer release fixes, idna did not move.
const crossing = resultOf([
  pkg("attrs", "24.2.0"),
  pkg("django", "5.1.4", { previous: { version: "4.2.16", cves: [finding("CVE-2024-45230", "HIGH", ["4.2.16"])], majorJump: true } }),
  pkg("ecdsa", "0.19.1", { cves: [finding("CVE-2024-23342", "HIGH")], previous: { version: "0.19.1", cves: [finding("CVE-2024-23342", "HIGH")], majorJump: false } }),
  pkg("idna", "3.10", { files: [], previous: { version: "3.10", cves: [], majorJump: false } }),
  pkg("jinja2", "3.1.4", { cves: [finding("CVE-2024-56201", "MEDIUM", ["3.1.5"])], previous: { version: "3.1.4", cves: [finding("CVE-2024-56201", "MEDIUM", ["3.1.5"])], majorJump: false } }),
  pkg("pillow", "10.4.0", { previous: { version: "10.2.0", cves: [finding("CVE-2024-28219", "HIGH", ["10.3.0"])], majorJump: false } }),
  pkg("psycopg2", "2.9.10", { wheel: undefined, previous: { version: "2.9.9", cves: [], majorJump: false } }),
  pkg("requests", "2.32.0", { yanked: { reason: "Yanked due to conflicts with CVE-2024-35195 mitigation" }, previous: { version: "2.32.0", cves: [], majorJump: false } }),
])
crossing.blocking = [{ name: "psycopg2", version: "2.9.10", kind: "source-only", detail: "source distribution only", pinnedAt: [{ file: "requirements.txt", line: 4 }] }]

const names = (list: PipPackage[]) => list.map((p) => p.name)

describe("pipGroups", () => {
  it("puts each package in one group, first match", () => {
    const groups = pipGroups(crossing)
    expect(names(groups["no-wheel"])).toEqual(["psycopg2"])
    expect(names(groups.reasons)).toEqual(["django", "ecdsa", "requests"])
    expect(names(groups.changed)).toEqual(["pillow"])
    expect(names(groups.added)).toEqual(["attrs"])
    expect(names(groups.fix)).toEqual(["jinja2"])
    expect(names(groups.unchanged)).toEqual(["idna"])
    expect(groups.packages).toEqual([])
    const all = Object.values(groups).flat().map((p) => p.name)
    expect(all.sort()).toEqual(names(crossing.packages).sort())
  })

  it("shows fix then packages with no previous crossing", () => {
    const first = resultOf([pkg("attrs", "24.2.0"), pkg("jinja2", "3.1.4", { cves: [finding("CVE-2024-56201", "MEDIUM", ["3.1.5"])] })], { previous: undefined })
    const groups = pipGroups(first)
    expect(names(groups.fix)).toEqual(["jinja2"])
    expect(names(groups.packages)).toEqual(["attrs"])
    expect(groups.added).toEqual([])
    expect(groups.unchanged).toEqual([])
  })
})

describe("pipNeededReasons", () => {
  it("puts a package in each reasons band it needs", () => {
    const both = resultOf([
      pkg("urllib3", "2.0.0", {
        cves: [finding("CVE-2025-0001", "LOW")],
        yanked: { reason: "" },
        previous: { version: "1.26.20", cves: [], majorJump: true },
      }),
    ])
    expect(pipNeededReasons(both)).toEqual([
      { kind: "major-jump", name: "urllib3", key: "major-jump:urllib3" },
      { kind: "cve-without-fix", name: "urllib3", key: "cve-without-fix:urllib3" },
      { kind: "yanked", name: "urllib3", key: "yanked:urllib3" },
    ])
  })

  it("asks per band in the set's order", () => {
    expect(pipNeededReasons(crossing).map((n) => n.key)).toEqual(["major-jump:django", "cve-without-fix:ecdsa", "yanked:requests"])
  })

  it("reads a fix of blank versions as no fix, as the server does", () => {
    const blank = resultOf([pkg("ecdsa", "0.19.1", { cves: [finding("CVE-2024-23342", "HIGH", [" "])] })])
    expect(pipNeededReasons(blank).map((n) => n.key)).toEqual(["cve-without-fix:ecdsa"])
  })

  it("reads a 0.7.0 analysis as a first crossing", () => {
    // pip-result.json as 0.7.0 writes it: no previous crossing, no yanked mark, no pin places; its yanked
    // release is a warning sentence.
    const legacy = {
      target,
      files: ["requirements.txt"],
      packages: [
        { name: "requests", version: "2.32.0", files: ["requirements.txt"], wheel: wheel("requests", "2.32.0"), cves: [] },
        { name: "jinja2", version: "3.1.4", files: [], wheel: wheel("jinja2", "3.1.4"), cves: [{ id: "CVE-2024-56201", severity: "MEDIUM", fixedVersions: ["3.1.5"], title: "jinja2: sandbox breakout" }] },
      ],
      blocking: [],
      warnings: ["requests==2.32.0 is yanked on the index: Yanked due to conflicts with CVE-2024-35195 mitigation"],
    } as PipAnalysisResult
    expect(pipNeededReasons(legacy)).toEqual([])
    const groups = pipGroups(legacy)
    expect(names(groups.fix)).toEqual(["jinja2"])
    expect(names(groups.packages)).toEqual(["requests"])
    expect(groups.changed).toEqual([])
    expect(pipCveTotals(legacy)).toEqual({ after: [0, 0, 1, 0, 0] })
  })
})

describe("pipCveTotals", () => {
  it("totals known CVEs before and after", () => {
    const left = resultOf([pkg("ecdsa", "0.19.1", { cves: [finding("CVE-2024-23342", "HIGH")], previous: { version: "0.19.0", cves: [finding("CVE-2024-23342", "HIGH"), finding("CVE-2023-0001", "CRITICAL", ["0.19.1"])], majorJump: false } })], {
      removed: [{ name: "py", version: "1.11.0", cves: [finding("CVE-2022-42969", "MEDIUM")] }],
    })
    expect(pipCveTotals(left)).toEqual({ before: [1, 1, 1, 0, 0], after: [0, 1, 0, 0, 0] })
  })

  it("counts an id once across packages", () => {
    const twice = resultOf([pkg("a", "1.0", { cves: [finding("CVE-1", "LOW")] }), pkg("b", "1.0", { cves: [finding("CVE-1", "LOW")] })], { previous: undefined })
    expect(pipCveTotals(twice)).toEqual({ after: [0, 0, 0, 1, 0] })
  })
})

describe("pipWaiting", () => {
  it("counts what needs you", () => {
    expect(pipWaiting(crossing, {})).toEqual({ noWheel: ["psycopg2"], missing: ["django", "ecdsa", "requests"] })
    const written = { "major-jump:django": "Moved in branch django-5", "cve-without-fix:ecdsa": "Verifies only", "yanked:requests": "  " }
    expect(pipWaiting(crossing, written)).toEqual({ noWheel: ["psycopg2"], missing: ["requests"] })
  })

  it("keeps a reason the archive refuses waiting", () => {
    expect(pipWaiting(crossing, { "major-jump:django": "two\nlines", "cve-without-fix:ecdsa": "ok", "yanked:requests": "ok" }).missing).toEqual(["django"])
  })
})

describe("pipReasonsToSend", () => {
  it("sends one reason per kind and package, trimmed", () => {
    const needed = pipNeededReasons(crossing)
    const texts = { "major-jump:django": " Moved in branch django-5 ", "cve-without-fix:ecdsa": "Verifies only", "yanked:requests": "Client tests run on 2.32.0" }
    expect(pipReasonsToSend(needed, texts)).toEqual([
      { kind: "major-jump", dependencies: ["django"], text: "Moved in branch django-5" },
      { kind: "cve-without-fix", dependencies: ["ecdsa"], text: "Verifies only" },
      { kind: "yanked", dependencies: ["requests"], text: "Client tests run on 2.32.0" },
    ])
  })
})

// A ranked update as pip-result.json holds it, with public packages and invented counts: django and
// certifi move inside their line, jinja2 too with 3.1.5 and 3.1.6 to choose from, urllib3 stays on 1.26
// with 2.2.3 as its jump, idna has nothing newer to take, orjson keeps a CVE whose fix has no wheel for
// the target, and requests pulls in charset-normalizer, which the proposal moves.
type Pin = NonNullable<PipAnalysisResult["pins"]>[number]
const pinned = (name: string, version: string, file: string, line: number, more: Partial<PipPackage> = {}) => pkg(name, version, { files: [file], pinnedAt: [{ file, line }], ...more })
const DJANGO_CVES = [finding("CVE-2024-45230", "HIGH", ["4.2.16"]), finding("CVE-2024-42005", "CRITICAL", ["4.2.15"])]
const JINJA_CVES = [finding("CVE-2024-56201", "MEDIUM", ["3.1.5"]), finding("CVE-2025-27516", "MEDIUM", ["3.1.6"])]
const ORJSON_CVE = { ...finding("CVE-2024-27454", "MEDIUM", ["3.9.15"]), noWheelFix: { version: "3.9.15", publishes: "other-platforms" as const } }
const pinsAsWritten = [
  pinned("certifi", "2023.7.22", "constraints.txt", 4, { cves: [finding("CVE-2024-39689", "LOW", ["2024.7.4"])] }),
  pkg("charset-normalizer", "2.0.12", { files: [] }),
  pinned("django", "4.2.11", "requirements.txt", 2, { declared: "Django", cves: DJANGO_CVES }),
  pinned("idna", "3.7", "constraints.txt", 3),
  pinned("jinja2", "3.0.3", "requirements.txt", 4, { declared: "Jinja2", cves: JINJA_CVES }),
  pkg("markupsafe", "2.1.5", { files: [] }),
  pinned("orjson", "3.9.10", "requirements.txt", 6, { cves: [ORJSON_CVE] }),
  pinned("requests", "2.32.4", "requirements.txt", 3),
  pinned("urllib3", "1.26.20", "requirements.txt", 5, { cves: [finding("CVE-2025-50181", "HIGH", ["2.5.0"])] }),
]
const proposedSet = [
  pinned("certifi", "2024.7.4", "constraints.txt", 4),
  pkg("charset-normalizer", "3.4.2", { files: [], via: ["requests"], cves: [finding("CVE-2099-0001", "LOW")] }),
  pinned("django", "4.2.16", "requirements.txt", 2, { declared: "Django" }),
  pinned("idna", "3.7", "constraints.txt", 3),
  pinned("jinja2", "3.1.6", "requirements.txt", 4, { declared: "Jinja2" }),
  pkg("markupsafe", "2.1.5", { files: [], via: ["jinja2"] }),
  pinned("orjson", "3.9.10", "requirements.txt", 6, { cves: [ORJSON_CVE] }),
  pinned("requests", "2.32.4", "requirements.txt", 3),
  pinned("urllib3", "1.26.20", "requirements.txt", 5, { cves: [finding("CVE-2025-50181", "HIGH", ["2.5.0"])] }),
]
const pin = (name: string, version: string, file: string, line: number, more: Partial<Pin> = {}): Pin => ({ name, version, places: [{ file, line }], candidates: [], ...more })
const PINS: Pin[] = [
  pin("certifi", "2023.7.22", "constraints.txt", 4, { proposed: "2024.7.4", candidates: [{ version: "2024.7.4", uploaded: "2024-07-04", key: true, analysed: true, vector: [0, 0, 0, 0, 0], fixes: ["CVE-2024-39689"] }] }),
  pin("django", "4.2.11", "requirements.txt", 2, {
    proposed: "4.2.16",
    jump: "5.1.4",
    candidates: [
      { version: "5.1.4", uploaded: "2024-12-04", key: true, analysed: true, vector: [0, 0, 0, 0, 0], fixes: ["CVE-2024-42005", "CVE-2024-45230"] },
      { version: "4.2.16", uploaded: "2024-09-03", key: true, analysed: true, vector: [0, 0, 0, 0, 0], fixes: ["CVE-2024-42005", "CVE-2024-45230"] },
      { version: "4.2.15", uploaded: "2024-08-06", key: true, analysed: true, vector: [0, 1, 0, 0, 0], fixes: ["CVE-2024-42005"] },
    ],
  }),
  pin("idna", "3.7", "constraints.txt", 3),
  pin("jinja2", "3.0.3", "requirements.txt", 4, {
    proposed: "3.1.6",
    candidates: [
      { version: "3.1.6", uploaded: "2025-03-05", key: true, analysed: true, vector: [0, 0, 0, 0, 0], fixes: ["CVE-2024-56201", "CVE-2025-27516"] },
      { version: "3.1.5", uploaded: "2024-12-21", key: true, analysed: true, vector: [0, 0, 1, 0, 0], fixes: ["CVE-2024-56201"] },
      { version: "3.1.4", uploaded: "2024-05-05", analysed: true, vector: [0, 0, 2, 0, 0], blocks: ["yanked"] },
    ],
  }),
  pin("orjson", "3.9.10", "requirements.txt", 6, { candidates: [{ version: "3.9.15", blocks: ["no-wheel"] }] }),
  pin("requests", "2.32.4", "requirements.txt", 3),
  pin("urllib3", "1.26.20", "requirements.txt", 5, { jump: "2.5.0", candidates: [{ version: "2.5.0", uploaded: "2025-06-18", key: true, analysed: true, vector: [0, 0, 0, 0, 0], fixes: ["CVE-2025-50181"] }] }),
]
const rankedResult = resultOf(pinsAsWritten, { previous: undefined, pins: PINS, proposed: { packages: proposedSet } })
const NOW = new Date("2026-12-05T10:00:00Z")
const rowNames = (rows: { name: string }[]) => rows.map((row) => row.name)

describe("pinGroups", () => {
  it("groups pins as updated, kept on their major and unchanged", () => {
    const groups = pinGroups(rankedResult, {}, NOW)
    expect(rowNames(groups.updated)).toEqual(["django", "jinja2", "certifi"])
    expect(rowNames(groups.kept)).toEqual(["urllib3"])
    expect(rowNames(groups.unchanged)).toEqual(["idna", "requests"])
    const django = groups.updated[0]
    expect(django).toMatchObject({ name: "django", declared: "Django", places: ["requirements.txt:2"], from: "4.2.11", to: "4.2.16", fixed: [1, 1, 0, 0, 0], left: [0, 0, 0, 0, 0], age: "2 years", jump: "5.1.4" })
    expect(django.fixedIn).toBeUndefined()
    expect(groups.kept[0]).toMatchObject({ from: "1.26.20", to: "1.26.20", fixed: [0, 0, 0, 0, 0], left: [0, 1, 0, 0, 0], jump: "2.5.0" })
    // orjson waits for its reason in the reasons block, so no group lists it.
    expect([...groups.updated, ...groups.kept, ...groups.unchanged].map((row) => row.name)).not.toContain("orjson")
  })

  it("orders updated pins by the known CVEs they fix, worst first, then by name", () => {
    const two = PINS.map((p) => (p.name === "certifi" ? { ...p, name: "aiohttp" } : p))
    const pkgs = pinsAsWritten.map((p) => (p.name === "certifi" ? { ...p, name: "aiohttp", cves: [finding("CVE-2024-30251", "MEDIUM", ["2024.7.4"]), finding("CVE-2024-27306", "MEDIUM", ["2024.7.4"])] } : p))
    const fixesBoth = two.map((p) => (p.name === "aiohttp" ? { ...p, candidates: [{ ...p.candidates[0], fixes: ["CVE-2024-30251", "CVE-2024-27306"] }] } : p))
    const set = proposedSet.map((p) => (p.name === "certifi" ? { ...p, name: "aiohttp" } : p))
    const groups = pinGroups(resultOf(pkgs, { previous: undefined, pins: fixesBoth, proposed: { packages: set } }), {}, NOW)
    // jinja2 and aiohttp both fix two medium CVEs: the name breaks the tie.
    expect(rowNames(groups.updated)).toEqual(["django", "aiohttp", "jinja2"])
  })

  it("lists the packages pulled in, the changed ones first, with the pin that pulls each in", () => {
    const { pulledIn } = pinGroups(rankedResult, {}, NOW)
    expect(pulledIn).toEqual([
      { name: "charset-normalizer", from: "2.0.12", to: "3.4.2", via: "requests", cves: [0, 0, 0, 1, 0] },
      { name: "markupsafe", to: "2.1.5", via: "jinja2", cves: [0, 0, 0, 0, 0] },
    ])
  })

  it("counts known CVEs before against the previous crossing", () => {
    // A first crossing counts the set the files pin; a later one, the set the previous crossing held.
    const first = pinGroups(rankedResult, {}, NOW)
    expect(first.before).toEqual([1, 2, 3, 1, 0])
    expect(first.after).toEqual([0, 1, 1, 1, 0])
    const later = resultOf(
      pinsAsWritten.map((p) => (p.name === "django" ? { ...p, previous: { version: "4.2.9", cves: [...DJANGO_CVES, finding("CVE-2024-24680", "HIGH", ["4.2.10"])], majorJump: false } } : p)),
      { pins: PINS, proposed: { packages: proposedSet }, removed: [{ name: "py", version: "1.11.0", cves: [finding("CVE-2022-42969", "MEDIUM")] }] },
    )
    expect(pinGroups(later, {}, NOW).before).toEqual([1, 2, 1, 0, 0])
  })

  it("says fixed in when one later version of the line fixes all", () => {
    const chosen = pinGroups(rankedResult, { jinja2: "3.1.5" }, NOW).updated.find((row) => row.name === "jinja2")
    expect(chosen).toMatchObject({ to: "3.1.5", fixed: [0, 0, 1, 0, 0], left: [0, 0, 1, 0, 0], fixedIn: "3.1.6", age: "23 months" })
    // A version outside the line fixes urllib3's CVE: kept on its major, it names no fix.
    expect(pinGroups(rankedResult, {}, NOW).kept[0].fixedIn).toBeUndefined()
  })

  it("keeps a calendar-version pin on its line across years, so its fix on the next year counts", () => {
    expect(sameLine("2023.7.22", "2024.7.4")).toBe(true)
    // Either side read as a date keeps the line, as the server's rule does.
    expect(sameLine("0.9.1", "2023.1.0")).toBe(true)
    expect(sameLine("2023.1.0", "0.9.1")).toBe(true)
    expect(sameLine("1!2023.7.22", "2024.7.4")).toBe(false)
    const kept = pinGroups(rankedResult, { certifi: "2023.7.22" }, NOW).unchanged.find((row) => row.name === "certifi")
    expect(kept).toMatchObject({ from: "2023.7.22", to: "2023.7.22", fixedIn: "2024.7.4" })
  })

  it("treats an analysis without pins as today's", () => {
    expect(ranked(crossing)).toBe(false)
    expect(ranked(rankedResult)).toBe(true)
    expect(ranked(resultOf([pkg("attrs", "24.2.0")], { pins: [] }))).toBe(false)
  })
})
