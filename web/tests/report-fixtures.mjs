// Complete imports of other users, written as the store writes them (import.json, with the signed review kept beside it
// in review.json), so the gate reads their reports as another signed-in user does. Mid-month days keep every row in
// its month whatever the run's date and zone.
import { createHash } from "node:crypto"
import { mkdirSync, writeFileSync } from "node:fs"
import { join } from "node:path"

const sha = (text) => createHash("sha256").update(text).digest("hex")
const iso = (id) => {
  const [stamp] = id.split("-")
  return `${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}T${stamp.slice(9, 11)}:${stamp.slice(11, 13)}:${stamp.slice(13, 15)}Z`
}
const later = (time, minutes) => new Date(Date.parse(time) + minutes * 60_000).toISOString().replace(".000Z", "Z")

// The longest username a token may carry, 58 characters.
const LONG_USER = "aleksandra.wisniewska-kowalczyk.supply-chain-platform-team"
// A 65-character archive file name.
const LONG_FILE = `${"procurement-supplier-onboarding-portal-regenerated-2026-11-1".slice(0, 58)}.tar.gz`

export const REPORT_IDS = {
  usual: "20261126T094100Z-e0000001",
  quiet: "20261124T101500Z-e0000002",
  loaded: "20261125T150200Z-e0000003",
  worst: "20261127T081200Z-e0000004",
}

const at = (user, id) => `/reports/${user}/${id}`

function npmPackages(total, present) {
  return Array.from({ length: total }, (_, i) => {
    const name = `package-${String(i).padStart(4, "0")}`
    const there = i >= total - present
    return { name, version: "1.0.0", file: `npm/${name}/-/${name}-1.0.0.tgz`, state: there ? "present" : "published", reason: "", note: there ? "Nexus already holds these bytes" : "", size: 4096 }
  })
}

const zero = [0, 0, 0, 0, 0]
const vec = (critical, high, medium, low, unknown = 0) => [critical, high, medium, low, unknown]

/** The carried items the store derives from a review: one per dependency and version with a reason, per jump, per yanked release. */
function carriedOf(review) {
  const out = []
  const byDep = new Map()
  for (const c of review.left) {
    if (!c.reason) continue
    const key = `${c.dependency}@${c.version}`
    const item = byDep.get(key) ?? { kind: "cve", subject: key, ids: [], reason: c.reason }
    item.ids.push(c.id)
    byDep.set(key, item)
  }
  out.push(...byDep.values())
  for (const j of review.jumps) out.push({ kind: "jump", subject: j.family ?? j.packages[0].name, moves: j.packages.length, reason: j.reason })
  for (const y of review.yanked ?? []) out.push({ kind: "yanked", subject: `${y.dependency}@${y.version}`, reason: y.reason })
  return out
}

function crossingReview(review) {
  const jumps = review.jumps.reduce((n, j) => n + j.packages.length, 0)
  const carried = new Set(review.left.filter((c) => c.reason).map((c) => `${c.dependency}@${c.version}`)).size
  return { updated: review.updates.length + jumps, cvesBefore: review.cves.before, ...(review.cves.after ? { cvesAfter: review.cves.after } : {}), carried, jumps }
}

function importOf({ id, user, project, ecosystem = "npm", file, packages, review, size, sealedAt }) {
  const createdAt = iso(id)
  const root = ecosystem === "pip" ? "packages/pip/" : "packages/npm/"
  const folder = `${createdAt.slice(0, 10)}-${project}/`
  const archiveKey = `${root}${folder}${file}`
  const archiveSha = sha(`report-${id}`)
  const n = (state) => packages.filter((p) => p.state === state).length
  const report = {
    outcome: "complete", reason: "", unencrypted: false, importVersion: "0.9.0",
    archive: { file, sha256: archiveSha, size },
    toolVersion: "0.9.0", analysisId: "20261120T083000Z",
    ...(ecosystem === "pip" ? { ecosystem: "pip" } : {}),
    target: ecosystem === "pip" ? { os: "linux", cpu: "x86_64", libc: "", node: "", pnpmVer: "", python: "3.11.2", glibc: "2.28" } : { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "12.3.4" },
    nexus: { url: "http://127.0.0.1:18093", repository: ecosystem === "pip" ? "pypi-internal" : "npm-internal" },
    counts: { published: n("published"), present: n("present"), failed: 0 },
    packages, archiveChecked: true, publicKeySha256: sha(`report-key-${user}`),
    crossing: { project, sealedAt, packages: packages.length, review: crossingReview(review) },
  }
  const queuedAt = later(createdAt, 0)
  return {
    record: {
      formatVersion: 1, id, user, createdAt,
      archive: { key: archiveKey, etag: `"${sha(archiveKey).slice(0, 32)}"`, size },
      manifest: { key: `${root}${folder}manifest.json`, etag: `"${sha(`${archiveKey}m`).slice(0, 32)}"`, size: 4_200 },
      signature: { key: `${root}${folder}manifest.json.sig`, etag: `"${sha(`${archiveKey}s`).slice(0, 32)}"`, size: 64 },
      expectedSha256: archiveSha,
      attempts: [{ n: 1, status: "ended", queuedAt, startedAt: later(queuedAt, 1), endedAt: later(queuedAt, 11), outcome: "complete", report, removal: { removed: true, reason: "" } }],
      kept: { review: true, carried: carriedOf(review) },
    },
    review: { project, ...review },
    archiveSha,
  }
}

const updates = (names) => names.map(([name, from, to, fixed]) => ({ name, from, to, fixed, left: zero }))

const USUAL_UPDATES = updates([
  ["form-data", "4.0.0", "4.0.4", vec(1, 0, 0, 0)], ["axios", "1.6.0", "1.12.2", vec(0, 3, 0, 0)], ["lodash", "4.17.20", "4.17.21", vec(0, 2, 0, 0)],
  ["ws", "8.13.0", "8.18.3", vec(0, 1, 0, 0)], ["semver", "7.5.1", "7.5.4", vec(0, 1, 0, 0)], ["braces", "3.0.2", "3.0.3", vec(0, 1, 0, 0)],
  ["cross-spawn", "7.0.3", "7.0.6", vec(0, 1, 0, 0)], ["express", "4.18.2", "4.21.2", vec(0, 0, 2, 0)], ["follow-redirects", "1.15.2", "1.15.11", vec(0, 0, 3, 0)],
  ["postcss", "8.4.27", "8.5.6", vec(0, 0, 1, 0)], ["nanoid", "3.3.6", "3.3.11", vec(0, 0, 1, 0)], ["micromatch", "4.0.5", "4.0.8", vec(0, 0, 1, 0)],
  ["tough-cookie", "4.1.2", "4.1.4", vec(0, 0, 1, 0)], ["word-wrap", "1.2.3", "1.2.5", vec(0, 0, 1, 0)], ["serve-static", "1.15.0", "1.16.2", vec(0, 0, 0, 1)],
  ["cookie", "0.5.0", "0.7.1", vec(0, 0, 0, 1)], ["brace-expansion", "1.1.11", "1.1.12", vec(0, 0, 0, 1)],
])

const usual = () =>
  importOf({
    id: REPORT_IDS.usual, user: "lea.martin", project: "web-portal", file: "web-portal-2026-11-25.tar.gz", size: 101_187_584,
    sealedAt: "2026-11-25T16:20:00Z", packages: npmPackages(1284, 13),
    review: {
      cveDatabase: "2026-11-24",
      cves: { before: vec(1, 10, 11, 3), after: vec(0, 1, 1, 0) },
      updates: USUAL_UPDATES,
      kept: [{ name: "webpack-dev-server", version: "4.15.2", jump: "5.2.1" }, { name: "eslint-plugin-import", version: "2.29.1", jump: "3.0.0" }],
      jumps: [],
      left: [
        { dependency: "html-minifier", version: "4.0.0", id: "CVE-2022-37620", severity: "HIGH", package: "html-minifier", fixedIn: "", reason: "Dev dependency, runs at build time on our own HTML" },
        { dependency: "webpack-dev-server", version: "4.15.2", id: "CVE-2025-30360", severity: "MEDIUM", package: "webpack-dev-server", fixedIn: "5.2.1" },
      ],
      unchanged: 131,
    },
  })

const quiet = () =>
  importOf({
    id: REPORT_IDS.quiet, user: "lea.martin", project: "billing-api", ecosystem: "pip", file: "packages_pip.tar.gz", size: 81_920,
    sealedAt: "2026-11-23T09:00:00Z",
    packages: [
      { name: "six", version: "1.16.0", file: "six-1.16.0-py2.py3-none-any.whl", state: "published", reason: "", note: "" },
      { name: "idna", version: "3.10", file: "idna-3.10-py3-none-any.whl", state: "present", reason: "", note: "Nexus already holds these bytes" },
      { name: "markupsafe", version: "2.1.5", file: "MarkupSafe-2.1.5-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", state: "published", reason: "", note: "" },
    ],
    review: { cveDatabase: "2026-11-22", cves: { before: zero, after: zero }, updates: [], kept: [], jumps: [], left: [], unchanged: 3 },
  })

const family = (name, moves, reason) => ({ family: name, packages: moves.map(([n, from, to]) => ({ name: n, from, to })), reason })

const loaded = () => {
  const electron = Array.from({ length: 40 }, (_, i) => ({
    dependency: "electron", version: "22.3.27", id: `CVE-2024-${String(36000 + i * 7)}`,
    severity: i < 2 ? "CRITICAL" : i < 17 ? "HIGH" : i < 35 ? "MEDIUM" : "LOW", package: "electron", fixedIn: "23.3.13",
  }))
  return importOf({
    id: REPORT_IDS.loaded, user: "lea.martin", project: "kiosk-ui", file: "kiosk-ui-2026-11-25.tar.gz", size: 196_400_000,
    sealedAt: "2026-11-24T10:00:00Z", packages: npmPackages(1107, 40),
    review: {
      cveDatabase: "2026-11-23",
      cves: { before: vec(5, 23, 24, 6), after: vec(4, 18, 19, 5) },
      updates: USUAL_UPDATES.slice(0, 8),
      kept: [{ name: "electron", version: "22.3.27", jump: "23.3.13" }],
      jumps: [
        family("React 19", [["react", "18.3.1", "19.2.0"], ["react-dom", "18.3.1", "19.2.0"], ["@types/react", "18.3.12", "19.2.2"], ["@types/react-dom", "18.3.1", "19.2.2"], ["react-router-dom", "6.30.1", "7.9.4"], ["@testing-library/react", "15.0.7", "16.3.0"]],
          "Moved to React 19 in branch react-19. The kiosk test suite and the Playwright run on the three terminal models pass, and the release candidate ran a full week at the Lyon site with no crash report. The two class components left were rewritten with hooks in PR #508."),
        family("ESLint 9", [["eslint", "8.57.1", "9.38.0"], ["@typescript-eslint/parser", "7.18.0", "8.46.1"], ["@typescript-eslint/eslint-plugin", "7.18.0", "8.46.1"], ["eslint-plugin-react-hooks", "4.6.2", "5.2.0"]], "Flat config done in PR #412, lint passes on main"),
        family("Vite 7", [["vite", "5.4.20", "7.1.12"], ["@vitejs/plugin-react", "4.7.0", "5.0.4"]], "CI and every dev machine run Node 22; Vite 7 builds the app"),
        family("date-fns 4", [["date-fns", "2.30.0", "4.1.0"]], "Versions 3 and 4 changed the default exports and the time zone handling. Every call goes through src/lib/dates.ts, whose unit tests cover the six formats the kiosk prints; they pass on 4.1.0 with the same output, checked against receipts from October."),
        family("zod 4", [["zod", "3.25.76", "4.1.12"]], "Schemas only check our own API's answers; the breaking changes in the migration guide touch error messages, which the kiosk never shows."),
        family("uuid 13", [["uuid", "9.0.1", "13.0.0"]], "Only v4 ids for local drafts. 13.0.0 drops CommonJS, and the app is ESM since PR #377."),
      ],
      left: [
        ...electron,
        { dependency: "vm2", version: "3.9.19", id: "CVE-2023-37466", severity: "CRITICAL", package: "vm2", fixedIn: "", reason: "The kiosk's plugin preview runs vendor scripts we sign ourselves, never user input. vm2 is discontinued with no fixed release; moving to isolated-vm is tracked in issue #233 and waits on the Electron 22 pin, which the Windows 7 terminals at the Lyon and Lille sites still need." },
        { dependency: "vm2", version: "3.9.19", id: "CVE-2023-37903", severity: "CRITICAL", package: "vm2", fixedIn: "", reason: "The kiosk's plugin preview runs vendor scripts we sign ourselves, never user input. vm2 is discontinued with no fixed release; moving to isolated-vm is tracked in issue #233 and waits on the Electron 22 pin, which the Windows 7 terminals at the Lyon and Lille sites still need." },
        { dependency: "xlsx", version: "0.18.5", id: "CVE-2023-30533", severity: "HIGH", package: "xlsx", fixedIn: "", reason: "SheetJS publishes its fixed versions on its own CDN, never on npm, so this side cannot take them. We only parse the stock exports our back office writes, never a file a user uploads." },
        { dependency: "xlsx", version: "0.18.5", id: "CVE-2024-22363", severity: "HIGH", package: "xlsx", fixedIn: "", reason: "SheetJS publishes its fixed versions on its own CDN, never on npm, so this side cannot take them. We only parse the stock exports our back office writes, never a file a user uploads." },
        { dependency: "ip", version: "2.0.1", id: "CVE-2024-29415", severity: "HIGH", package: "ip", fixedIn: "", reason: "Comes with socks-proxy-agent through the updater. No release fixes it, and the updater only parses the terminal's own fixed address." },
        { dependency: "request", version: "2.88.2", id: "CVE-2023-28155", severity: "MEDIUM", package: "request", fixedIn: "", reason: "Deprecated, no fix. Only the label printer driver uses it, on 127.0.0.1." },
      ],
      unchanged: 96,
    },
  })
}

const worst = () => {
  const reason = (i) => `${i + 1}. ${"Checked on every terminal model and in the staging cluster before the freeze; the migration notes list nothing the kiosk calls, and the smoke tests ran green on the release candidate for a full week at both sites. ".repeat(3)}`.slice(0, 300)
  const long = (i) => `@procurement-supplier-onboarding/very-long-scoped-package-name-${String(i).padStart(2, "0")}`
  const jumps = Array.from({ length: 12 }, (_, i) => ({
    ...(i % 3 === 0 ? {} : { family: `${long(i)} ${i + 2}` }),
    packages: [{ name: long(i), from: "1.0.0-beta.20261127.123456789", to: `${i + 2}.0.0-rc.20261127.987654321` }],
    reason: reason(i),
  }))
  const left = Array.from({ length: 12 }, (_, i) => ({
    dependency: long(i + 20), version: "10.20.30-alpha.20261127.123456", id: `CVE-2026-${String(400000 + i)}`, severity: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"][i % 5], package: long(i + 20),
    fixedIn: i % 2 ? "" : "11.0.0-rc.20261127.654321", ...(i % 2 ? { reason: reason(i + 12) } : {}),
  }))
  return importOf({
    id: REPORT_IDS.worst, user: LONG_USER, project: "procurement-supplier-onboarding-portal-a", file: LONG_FILE, size: 9_999_999_999,
    sealedAt: "2026-11-26T22:00:00Z", packages: npmPackages(1300, 300),
    review: {
      cveDatabase: "2026-11-26",
      cves: { before: vec(120, 1300, 2400, 999, 12), after: vec(3, 300, 900, 450, 14) },
      updates: Array.from({ length: 40 }, (_, i) => ({ name: long(i + 40), from: "1.2.3-beta.20261127.111111111", to: "1.9.9-rc.20261127.999999999", fixed: vec(i % 2, 3, 12, 1, 1), left: zero })),
      kept: Array.from({ length: 18 }, (_, i) => ({ name: long(i + 80), version: "2.0.0-alpha.20261127.222222", jump: "3.0.0-rc.20261127.333333" })),
      jumps, left, unchanged: 1100,
      yanked: [{ dependency: long(99), version: "4.5.6-post.20261127", indexReason: reason(30), reason: reason(31) }],
    },
  })
}

/** Writes every report's record and kept review under the data directory, as the store keeps them. */
export function seedReports(data) {
  for (const { record, review } of [usual(), quiet(), loaded(), worst()]) {
    const folder = join(data, "imports", record.user, record.id)
    mkdirSync(folder, { recursive: true })
    writeFileSync(join(folder, "review.json"), `${JSON.stringify(review)}\n`, { mode: 0o600 })
    writeFileSync(join(folder, "import.json"), `${JSON.stringify(record, null, 2)}\n`)
  }
}

// The Compare field of the checks, filled once it shows, as a paste would.
const paste = (value) => async (page) => {
  await page.addInitScript((text) => {
    new MutationObserver((_, observer) => {
      const field = [...document.querySelectorAll("input")].find((i) => i.labels?.[0]?.textContent === "Compare with the connected side")
      if (!field) return
      observer.disconnect()
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(field, text)
      field.dispatchEvent(new Event("input", { bubbles: true }))
    }).observe(document, { childList: true, subtree: true })
  }, value)
}

const USUAL = at("lea.martin", REPORT_IDS.usual)
const LOADED = at("lea.martin", REPORT_IDS.loaded)
const WORST = at(LONG_USER, REPORT_IDS.worst)

// Every report is read by bob, who started none of them. Widths beyond the usual two stand for 200 % zoom at 1280.
export const REPORT = {
  routes: [
    { path: USUAL, user: "bob", name: "hover", ready: "Integrity", hover: { role: "button", name: "Copy link" } },
    { path: USUAL, user: "bob", ready: "Integrity", open: { role: "button", name: "What a CVE is", opens: { role: "link", name: "Read more" } } },
    { path: USUAL, user: "bob", ready: "Integrity", grant: ["clipboard-read", "clipboard-write"], open: { role: "button", name: "Copy link", said: "Copied" } },
    { path: USUAL, user: "bob", name: "equal", before: paste(usual().archiveSha), ready: "Integrity", open: { role: "button", name: "Compare", opens: { role: "textbox", name: "Compare with the connected side" } } },
    { path: USUAL, user: "bob", ready: "Integrity", open: { role: "button", name: "Show all 17", opens: { role: "button", name: "Show fewer" } } },
    { path: at("lea.martin", REPORT_IDS.quiet), user: "bob", ready: "Integrity" },
    { path: LOADED, user: "bob", ready: "Integrity" },
    { path: LOADED, user: "bob", ready: "Integrity", open: { role: "button", name: "Show the 40 ids", opens: { role: "button", name: "Hide the ids" } } },
    { path: WORST, user: "bob", ready: "Integrity", widths: [1024, 1280, 640] },
    { path: WORST, user: "bob", ready: "Integrity", widths: [1024, 1280], open: { role: "button", name: "Show all 40", opens: { role: "button", name: "Show fewer" } } },
  ],
  phone: [{ path: WORST, user: "bob", ready: "Integrity" }],
}
