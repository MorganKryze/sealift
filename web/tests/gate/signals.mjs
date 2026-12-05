// The Signals band on an npm update's, an add's and a pip crossing's Review, and Decide on their packages. `seed`
// writes each npm project as the store writes it: ranking.json with `signals`, `malicious`, `signalsChecked`, `pinOffers` and `pins`, pins.json for an
// analysis that pinned, and each candidate's pnpm-lock.yaml, from which the server's
// review-check reads what the selection ships. The server answers every route, review-check included; a reason
// sits in sessionStorage, as the Review keeps it. An add keeps add.json and ranking.json with `add`. The gate's
// server has no pip index, so the pip project and its check are answered by page.route, its pipResult as
// pip-result.json holds it with `signals`. Package names are public; accounts, dates and scripts are made up.

import { createHash } from "node:crypto"
import { mkdirSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"

const NPM = "registry.npmjs.org"
const CREATED = "2026-12-02T09:00:00Z"
const DATABASE = "2026-12-02T06:12:00Z"
const ANALYSIS = "20261202T101500Z"
const SEEN = "2026-12-02"
const NPM_TARGET = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "10.34.5" }
const ZERO = [0, 0, 0, 0, 0]
const CHECKED = { day: SEEN, registry: NPM, osv: "api.osv.dev", lists: ["npm 2026-11-30 sha256:" + "a".repeat(64)] }
const INTEGRITY = `sha512-${"A".repeat(86)}==`

const sha = (text) => createHash("sha256").update(text).digest("hex")
const fill = (start, length, word) => {
  let text = start
  while (text.length < length) text += word
  return `${text.slice(0, length - 1)}x`
}

function writer(root, project) {
  return (path, content) => {
    const file = join(root, "projects", project, path)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, typeof content === "string" ? content : JSON.stringify(content, null, 2))
  }
}

const lockfile = (keys) => `lockfileVersion: '9.0'\npackages:\n${keys.map((k) => `  '${k}':\n    resolution: {integrity: ${INTEGRITY}}\n`).join("")}`

// Earlier versions' UTC days, one every `step` days back from `last`, oldest first.
function days(count, last, step) {
  const end = Date.parse(last)
  return Array.from({ length: count }, (_, i) => new Date(end - (count - 1 - i) * step * 86_400_000).toISOString().slice(0, 10))
}

const source = { kind: "registry", host: NPM }
const publisher = (account, earlier) => ({ kind: "new-publisher", seen: SEEN, source, facts: { publisher: account, earlier, earlierCount: earlier.length } })
const gone = (before) => ({ kind: "provenance-gone", seen: SEEN, source, facts: { attested: false, before: { version: before, published: "2025-03-14T10:00:00Z", repository: "github.com/omgovich/colord", workflow: ".github/workflows/release.yml", ref: "refs/tags/v" + before } } })
const script = (command, previous) => ({ kind: "install-script", seen: SEEN, source, facts: { script: "postinstall", command, previous } })
const run = (from, to, count, firstDate, lastDate, account, repository) => ({ from, to, count, firstDate, lastDate, publisher: account, ...(repository ? { repository, workflow: "release.yml" } : {}) })
const signalled = (name, version, signals, more = {}) => ({ name, version, published: "2026-11-29T09:00:00Z", dates: days(40, "2026-10-01", 30), signals, ...more })

/**
 * An npm update: each direct dependency moves from `current` to `best`, its candidate lockfile holding itself and
 * the hidden packages `brings` lists. The project's own lockfile is not read: the selection ships the candidates.
 */
function npmUpdate(root, id, deps, signals, malicious, pinning = {}) {
  const write = writer(root, id)
  const manifest = JSON.stringify({ name: id, dependencies: Object.fromEntries(deps.map((d) => [d.name, d.current])) }, null, 2)
  write("package.json", manifest)
  write("project.json", { id, name: id, target: NPM_TARGET, createdAt: CREATED, manifestSha256: sha(manifest) })
  const analysis = (path, content) => write(`analyses/${ANALYSIS}/${path}`, content)
  const candidate = (version) => ({ version, vector: ZERO, cves: [], signals: [], key: true, resolved: true, published: "2026-11-29T09:00:00Z" })
  const result = (after) => ({
    target: NPM_TARGET,
    before: ZERO,
    after,
    dependencies: deps.map((d) => ({ name: d.name, current: d.current, best: d.best, vector: ZERO, cves: [], candidates: [candidate(d.best)] })),
    warnings: [],
    signals,
    ...(malicious ? { malicious } : {}),
    signalsChecked: CHECKED,
    ...pinning,
  })
  analysis("status.json", { state: "done", pnpmVersion: "10.34.5", trivyVersion: "0.76.2", trivyDbDate: DATABASE })
  if (pinning.pins) analysis("pins.json", pinning.pins)
  analysis("candidates.json", JSON.stringify(result(null), null, 2))
  analysis("ranking.json", JSON.stringify(result(ZERO), null, 2))
  for (const d of deps) analysis(`candidates/${d.name}@${d.best}/pnpm-lock.yaml`, lockfile([`${d.name}@${d.best}`, ...(d.brings ?? [])]))
}

const UPDATE_DEPS = [
  { name: "classnames", current: "2.5.1", best: "2.5.2" },
  { name: "colord", current: "2.9.3", best: "2.9.4" },
  { name: "puppeteer", current: "24.10.0", best: "24.10.1", brings: ["@puppeteer/browsers@2.10.5", "tar-fs@2.1.4"] },
  { name: "react-hook-form", current: "7.62.0", best: "7.63.0" },
]
const UPDATE_SIGNALS = [
  signalled("colord", "2.9.4", [publisher("colord-release", [run("2.0.0", "2.9.1", 38, "2021-04-01", "2024-08-01", "omgovich"), run("2.9.2", "2.9.3", 2, "2024-10-02", "2025-03-14", "omgovich", "omgovich/colord")]), gone("2.9.3")], { direct: true, dates: days(40, "2025-03-14", 35) }),
  signalled("react-hook-form", "7.63.0", [publisher("rhf-release", [run("1.0.0", "7.62.0", 213, "2021-03-01", "2026-10-30", "bluebill1049")])], { direct: true, published: "2026-11-27T09:00:00Z", dates: days(213, "2026-10-30", 7) }),
  signalled("tar-fs", "2.1.4", [publisher("tarfs-maint", [run("0.1.0", "2.1.1", 42, "2016-01-10", "2024-05-01", "mafintosh")])], { path: ["puppeteer", "@puppeteer/browsers"], published: "2026-11-26T09:00:00Z", dates: days(42, "2024-05-01", 70) }),
  signalled("classnames", "2.5.2", [script("node scripts/setup.js", "2.5.1")], { direct: true, published: "2026-11-28T09:00:00Z", dates: days(26, "2024-11-01", 140) }),
]
const MALICIOUS = [{ name: "tar-fs", version: "2.1.4", id: "MAL-2026-1234", published: "2026-12-01T08:00:00Z", modified: "2026-12-01T08:00:00Z", summary: "Malicious code in tar-fs (npm)" }]

// The worst case: 157 signals in 155 packages, 142 of them under @aws-sdk with one new publisher.
const AWS = Array.from({ length: 142 }, (_, i) => `@aws-sdk/client-${String(i).padStart(3, "0")}`)
const LONG_NAME = fill("@northwind-platform-engineering/", 214, "design-system-tokens-")
const LONG_ACCOUNT = fill("northwind-release-", 100, "automation-")
const LONG_COMMAND = fill("node ./lib/getExePath.js --verify-platform-binary ", 200, "--check ")
const OTHERS = [
  ["@typescript-eslint/eslint-plugin", "8.46.2", [publisher("typescript-eslint-releases", []), gone("8.46.1")]],
  ["@mui/material", "7.3.4", [publisher("mui-release", []), gone("7.3.2")]],
  [LONG_NAME, "7.0.0-dev.20261130.1", [publisher(LONG_ACCOUNT, [])]],
  ["@typescript/native-preview", "7.0.0-dev.20261130.1", [script(LONG_COMMAND, "7.0.0-dev.20261101.1")]],
  ...["@sentry/browser", "pg", "date-fns", "ky"].map((name) => [name, "9.9.9", [publisher(`${name.replace(/\W/g, "")}-bot`, [])]]),
  ...["zod", "chart.js", "dompurify"].map((name) => [name, "9.9.9", [gone("9.9.8")]]),
  ...["msw", "protobufjs"].map((name) => [name, "9.9.9", [script("node scripts/postinstall.js", "9.9.8")]]),
]
const WORST_SIGNALS = [
  ...AWS.map((name, i) => signalled(name, "3.901.0", [publisher("aws-sdk-release-bot", [])], i === 0 ? { direct: true } : { path: ["@aws-sdk/client-000"] })),
  ...OTHERS.map(([name, version, signals]) => signalled(name, version, signals, { path: ["@aws-sdk/client-000"] })),
]
const WORST_DEPS = [{ name: "@aws-sdk/client-000", current: "3.896.0", best: "3.901.0", brings: [...AWS.slice(1).map((n) => `${n}@3.901.0`), ...OTHERS.map(([n, v]) => `${n}@${v}`)] }]

// Pin offers tar-fs back at the version the project held, which keeps a CVE fixed only above it.
const PIN_OFFERS = { "tar-fs@2.1.4": { version: "2.1.1", held: "2.1.1", cves: ["CVE-2024-12905"] } }
const PIN_REASON = "tar-fs only unpacks the browser download in CI; held on 2.1.1 until tarfs-maint is confirmed."
const PINS = [{ name: "tar-fs", from: "2.1.4", to: "2.1.1", path: ["puppeteer", "@puppeteer/browsers"], reason: PIN_REASON }]
const PINNED_DEPS = UPDATE_DEPS.map((d) => (d.brings ? { ...d, brings: ["@puppeteer/browsers@2.10.5", "tar-fs@2.1.1"] } : d))
const PINNED_SIGNALS = UPDATE_SIGNALS.filter((s) => s.name !== "tar-fs")

const button = (name) => ({ role: "button", name })
const reasoned = (entries) => (page) => page.addInitScript(([key, value]) => sessionStorage.setItem(key, JSON.stringify(value)), [`sealift:reasons:${ANALYSIS}`, entries])
const reasonOf = (keys, text) => [`signal:${keys.join(",")}`, text]

/**
 * An npm add: each package `adds` names joins the project at its version, its candidate lockfile holding itself
 * and the hidden packages it brings, as add.json and ranking.json with `add` keep it.
 */
function npmAdd(root, id, adds, signals) {
  const write = writer(root, id)
  const manifest = JSON.stringify({ name: id, dependencies: { react: "19.2.0" } }, null, 2)
  write("package.json", manifest)
  write("project.json", { id, name: id, target: NPM_TARGET, createdAt: CREATED, manifestSha256: sha(manifest) })
  const analysis = (path, content) => write(`analyses/${ANALYSIS}/${path}`, content)
  const added = (name, version, via) => ({ name, version, ...(via ? { via } : {}), published: "2026-11-29T09:00:00Z", publisher: { state: "named", name: "made-up-maintainer" }, cves: [] })
  const result = {
    target: NPM_TARGET,
    before: ZERO,
    after: ZERO,
    dependencies: adds.map((a) => ({ name: a.name, current: "", vector: ZERO, cves: [], candidates: [{ version: a.version, vector: ZERO, cves: [], signals: [], key: true, resolved: true, published: "2026-11-29T09:00:00Z", leavesLine: false }] })),
    warnings: [],
    add: { unchanged: 120, peers: [], packages: adds.flatMap((a) => [added(a.name, a.version), ...(a.brings ?? []).map((key) => added(key.slice(0, key.lastIndexOf("@")), key.slice(key.lastIndexOf("@") + 1), a.name))]) },
    signals,
    signalsChecked: CHECKED,
  }
  analysis("status.json", { state: "done", pnpmVersion: "10.34.5", trivyVersion: "0.76.2", trivyDbDate: DATABASE })
  analysis("add.json", { alone: false, packages: adds.map(({ name, version }) => ({ name, version })) })
  analysis("ranking.json", JSON.stringify(result, null, 2))
  for (const a of adds) analysis(`candidates/${a.name}@${a.version}/pnpm-lock.yaml`, lockfile([`${a.name}@${a.version}`, ...(a.brings ?? [])]))
}

// An add of three packages: date-fns by a new account, @react-pdf/renderer whose two hidden packages share one,
// and papaparse with no signal.
const ADDS = [
  { name: "date-fns", version: "4.1.1" },
  { name: "@react-pdf/renderer", version: "4.3.1", brings: ["@react-pdf/layout@4.4.1", "@react-pdf/pdfkit@4.0.4"] },
  { name: "papaparse", version: "5.5.3" },
]
const ADD_SIGNALS = [
  signalled("date-fns", "4.1.1", [publisher("datefns-release", [run("0.1.0", "4.1.0", 120, "2014-10-01", "2024-09-17", "kossnocorp")])], { direct: true, dates: days(120, "2024-09-17", 30) }),
  ...["@react-pdf/layout@4.4.1", "@react-pdf/pdfkit@4.0.4"].map((key) => {
    const at = key.lastIndexOf("@")
    return signalled(key.slice(0, at), key.slice(at + 1), [publisher("reactpdf-bot", [run("1.0.0", "4.0.0", 60, "2018-01-01", "2025-06-01", "diegomura")])], { path: ["@react-pdf/renderer"] })
  }),
]
const ADD_PATH = `/crossings/signals-add?analysis=${ANALYSIS}`
const ADD_REASONS = Object.fromEntries([
  reasonOf(["date-fns@4.1.1"], "date-fns moved its releases to a release account on 17 Nov."),
  reasonOf(["@react-pdf/layout@4.4.1", "@react-pdf/pdfkit@4.0.4"], "The maintainer named reactpdf-bot in the 4.3.1 release notes."),
])

// A pip crossing whose tree takes attrs from a new account and certifi with a new install hook.
const PIP_ID = "signals-pip"
const PIP_TARGET = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
const PYPI = { kind: "registry", host: "pypi.org" }
const wheel = (name, version, i) => ({ file: `${name}-${version}-py3-none-any.whl`, url: `https://files.pythonhosted.org/packages/${name}-${version}.whl`, sha256: String(i).repeat(64).slice(0, 64), size: 48_000 + i, uploadedAt: "2026-11-29T09:00:00Z" })
const PIP_PACKAGES = ["attrs", "certifi", "httpx", "idna", "sniffio"].map((name, i) => ({ name, version: `24.${i}.0`, files: ["requirements.txt"], pinnedAt: [{ file: "requirements.txt", line: i + 1 }], wheel: wheel(name, `24.${i}.0`, i + 1), cves: [] }))
const PIP_SIGNALS = [
  signalled("attrs", "24.0.0", [{ ...publisher("attrs-release", [run("1.0.0", "23.2.0", 60, "2015-01-28", "2023-12-31", "hynek")]), source: PYPI }], { direct: true, dates: days(60, "2023-12-31", 50) }),
  signalled("certifi", "24.1.0", [{ kind: "provenance-gone", seen: SEEN, source: PYPI, facts: { attested: false, before: { version: "24.0.9", published: "2026-08-30T10:00:00Z", repository: "github.com/certifi/python-certifi", workflow: ".github/workflows/release.yml", ref: "refs/tags/24.0.9" } } }], { direct: true }),
]
const pipAnalysis = { id: ANALYSIS, projectId: PIP_ID, state: "done", createdAt: CREATED, uvVersion: "0.13.7", trivyVersion: "0.76.2", trivyDbDate: DATABASE, pipResult: { target: PIP_TARGET, files: ["requirements.txt"], packages: PIP_PACKAGES, blocking: [], warnings: [], signals: PIP_SIGNALS, signalsChecked: { ...CHECKED, registry: "pypi.org", lists: ["pip 2026-11-28 sha256:" + "b".repeat(64)] } } }
const pipProject = { id: PIP_ID, name: PIP_ID, ecosystem: "pip", pipTarget: PIP_TARGET, createdAt: CREATED, analyses: [pipAnalysis], exports: [] }
// The project, and the review-check as the export answers it: one need per signalled package, covered once a
// reason names it.
const pipCrossing = async (page) => {
  await page.route((url) => url.pathname === `/api/projects/${PIP_ID}`, (route) => (route.request().method() === "GET" ? route.fulfill({ json: pipProject }) : route.fallback()))
  await page.route((url) => url.pathname === `/api/projects/${PIP_ID}/analyses/${ANALYSIS}/review-check`, (route) => {
    const reasons = route.request().postDataJSON().reasons ?? []
    const needs = PIP_SIGNALS.map((s) => {
      const dependencies = [`${s.name}@${s.version}`]
      return { kind: "signal", dependencies, version: s.version, covered: reasons.some((r) => r.kind === "signal" && r.dependencies.join() === dependencies.join()) }
    })
    return route.fulfill({ json: { ready: needs.every((n) => n.covered), needs, refusals: [], reasonProblems: [] } })
  })
}
const PIP_REASONS = Object.fromEntries(PIP_SIGNALS.map((s) => reasonOf([`${s.name}@${s.version}`], "Checked against the project's release notes.")))
const both = (...steps) => async (page) => {
  for (const step of steps) await step(page)
}

export function seed(root) {
  npmUpdate(root, "signals-band", UPDATE_DEPS, UPDATE_SIGNALS)
  npmUpdate(root, "signals-refused", UPDATE_DEPS, UPDATE_SIGNALS, MALICIOUS)
  npmUpdate(root, "signals-pin", UPDATE_DEPS, UPDATE_SIGNALS, undefined, { pinOffers: PIN_OFFERS })
  npmUpdate(root, "signals-pinned", PINNED_DEPS, PINNED_SIGNALS, undefined, { pins: PINS })

  npmUpdate(root, "signals-worst", WORST_DEPS, WORST_SIGNALS)
  npmAdd(root, "signals-add", ADDS, ADD_SIGNALS)
}

const ALL_REASONS = Object.fromEntries(UPDATE_SIGNALS.map((s) => reasonOf([`${s.name}@${s.version}`], "Read the release notes and the diff of this version.")))
const PINNED_REASONS = Object.fromEntries(PINNED_SIGNALS.map((s) => reasonOf([`${s.name}@${s.version}`], "Read the release notes and the diff of this version.")))
const LONG_REASON = `${"The platform team checked the new release account against the vendor's security page and the signed tag. ".repeat(3).slice(0, 299)}.`
// Eleven of the fourteen reasons written: the group, the second package with two signals and nine of one signal.
const WORST_REASONS = Object.fromEntries([
  reasonOf(AWS.map((n) => `${n}@3.901.0`).sort(), LONG_REASON),
  reasonOf(["@mui/material@7.3.4"], "MUI announced its release account on 28 Nov."),
  ...OTHERS.slice(4).map(([name, version]) => reasonOf([`${name}@${version}`], "Checked against the tag on the project's repository.")),
])
const WIDTHS = [390, 1024, 1280]

// Runs in the page: what pulls a hidden package in starts where the words beside its version strip start.
const pathLinesUp = () => {
  const found = []
  let paths = 0
  for (const row of document.querySelectorAll("[data-signals-band] [data-reason-row]")) {
    const path = [...row.querySelectorAll("p")].find((p) => p.textContent.startsWith("Pulled in by"))
    const words = row.querySelector("[data-version-strip] + p")
    if (!path || !words) continue
    paths += 1
    const off = path.getBoundingClientRect().left - words.getBoundingClientRect().left
    if (Math.abs(off) > 1) found.push(`${path.textContent.slice(0, 80)} starts ${Math.round(off)}px from the words beside its version strip`)
  }
  if (paths === 0) found.push("no hidden package with its version strip and what pulls it in")
  return found
}

// Runs in the page: a refusal stands above the Signals band, and the page does not read as ready.
const refusedFirst = () => {
  const refused = document.querySelector("[data-review-refused]")
  const band = document.querySelector("[data-signals-band]")
  if (!refused || !band) return ["no Refused block above a Signals band"]
  const found = []
  if (!(refused.compareDocumentPosition(band) & Node.DOCUMENT_POSITION_FOLLOWING)) found.push("the Refused block sits below the Signals band")
  if (document.querySelector("h1")?.textContent === "Ready to seal") found.push("a refused Review heads Ready to seal")
  return found
}

export const states = [
  { path: "/crossings/signals-band", name: "the Signals band, a reason missing", ready: "Opens once 4 packages have a reason.", measure: pathLinesUp },
  { path: "/crossings/signals-band", name: "the earlier versions open", click: [button("Earlier versions of colord")], ready: "Earlier version" },
  { path: "/crossings/signals-band", name: "the signals explanation open", click: [button("What signals are")], ready: "Opens once 4 packages have a reason." },
  { path: "/crossings/signals-refused", name: "a malicious package refused first", before: reasoned(ALL_REASONS), ready: "OSV malicious packages lists tar-fs 2.1.4 as MAL-2026-1234: select versions whose trees do not hold it", measure: refusedFirst },
  { path: "/crossings/signals-band", name: "Signals band, ready to seal", before: reasoned(ALL_REASONS), ready: "Ready to seal" },
  { path: "/crossings/signals-band", name: "Decide on a direct dependency", click: [button("Decide colord")], ready: "Keep 2.9.3" },
  { path: "/crossings/signals-band", name: "Decide on a hidden dependency, no version to pin", click: [button("Decide tar-fs")], ready: "No version to pin: analyse again." },
  { path: "/crossings/signals-pin", name: "Decide on a hidden dependency, Pin chosen", click: [button("Decide tar-fs"), { role: "radio", name: "Pin 2.1.1" }], ready: "Known CVEs of 2.1.1 fixed above 2.1.1" },
  { path: "/crossings/signals-pinned", name: "the pinned analysis's Review, ready to seal", before: reasoned(PINNED_REASONS), ready: "1 pinned hidden dependency" },
  { path: "/crossings/signals-worst", name: "the Signals band, the worst case", widths: WIDTHS, before: reasoned(WORST_REASONS), click: [button("Packages of @aws-sdk")], ready: "@aws-sdk/client-014", measure: pathLinesUp },
  { path: "/crossings/signals-worst", name: "the worst case, every name of the group", widths: WIDTHS, before: reasoned(WORST_REASONS), click: [button("Packages of @aws-sdk"), button("Show all 142 packages")], ready: "@aws-sdk/client-141" },
  { path: ADD_PATH, name: "an add's Signals band, a reason missing", ready: "3 signals in 3 of 5 packages" },
  { path: ADD_PATH, name: "an add's Signals band, the group open", click: [button("Packages of @react-pdf")], ready: "@react-pdf/pdfkit" },
  { path: ADD_PATH, name: "an add's Signals band, ready to seal", before: reasoned(ADD_REASONS), ready: "Ready to seal" },
  { path: ADD_PATH, name: "Decide on an add's package", click: [button("Decide date-fns")], ready: "Back to Check" },
  { path: `/crossings/${PIP_ID}`, name: "a pip Review's Signals band, a reason missing", before: pipCrossing, ready: "2 signals in 2 of 5 packages" },
  { path: `/crossings/${PIP_ID}`, name: "a pip Review's Signals band, ready to seal", before: both(pipCrossing, reasoned(PIP_REASONS)), ready: "Ready to seal" },
  { path: `/crossings/${PIP_ID}`, name: "Decide on a pip package", before: pipCrossing, click: [button("Decide attrs")], ready: "attrs-release" },
]
