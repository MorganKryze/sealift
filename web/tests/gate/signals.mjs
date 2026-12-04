// The Signals band on an npm update's Review, and Decide on its packages. `seed` writes each project as the store
// writes it: ranking.json with `signals`, `malicious`, `signalsChecked`, `pinOffers` and `pins`, pins.json for an
// analysis that pinned, and each candidate's pnpm-lock.yaml, from which the server's
// review-check reads what the selection ships. The server answers every route, review-check included; a reason
// sits in sessionStorage, as the Review keeps it. Package names are public; accounts, dates and scripts are made up.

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

export function seed(root) {
  npmUpdate(root, "signals-band", UPDATE_DEPS, UPDATE_SIGNALS)
  npmUpdate(root, "signals-refused", UPDATE_DEPS, UPDATE_SIGNALS, MALICIOUS)
  npmUpdate(root, "signals-pin", UPDATE_DEPS, UPDATE_SIGNALS, undefined, { pinOffers: PIN_OFFERS })
  npmUpdate(root, "signals-pinned", PINNED_DEPS, PINNED_SIGNALS, undefined, { pins: PINS })

  npmUpdate(root, "signals-worst", WORST_DEPS, WORST_SIGNALS)
}

const button = (name) => ({ role: "button", name })
const reasoned = (entries) => (page) => page.addInitScript(([key, value]) => sessionStorage.setItem(key, JSON.stringify(value)), [`sealift:reasons:${ANALYSIS}`, entries])
const reasonOf = (keys, text) => [`signal:${keys.join(",")}`, text]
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
]
