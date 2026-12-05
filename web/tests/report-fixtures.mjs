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

/** The facts of a signal the store keeps for the audit, set as its kind sets them. */
function shortFact({ kind, facts: f }) {
  const set = (fact) => Object.fromEntries(Object.entries(fact).filter(([, v]) => v !== undefined && v !== "" && v !== 0))
  switch (kind) {
    case "new-publisher":
      return f.roles?.length ? set({ account: f.roles[0].user, role: f.roles[0].role, others: f.roles.length - 1 }) : set({ account: f.publisher })
    case "provenance-gone":
      return set({ attested: f.attested, repository: f.repository })
    case "look-alike":
      return set({ like: f.like })
    case "new-package":
      return set({ created: f.created })
    case "install-script":
      return set({ script: f.script })
  }
  return {}
}

/**
 * The carried items the store derives from a review: one per dependency left out, per signalled package, per pin, per
 * dependency and version with a reason, per jump, per yanked release, per peer conflict.
 */
function carriedOf(review) {
  const out = (review.missing ?? []).map((m) => ({ kind: "missing", subject: `${m.dependency}@${m.version}`, reason: m.reason }))
  for (const p of review.signals ?? []) {
    if (p.signals.length === 0) continue
    const facts = p.signals.map((s) => ({ kind: s.kind, seen: s.seen, source: s.source, fact: shortFact(s) }))
    out.push({ kind: "signal", subject: `${p.name}@${p.version}`, signals: p.signals.length, facts, reason: p.reason })
  }
  for (const p of review.pins ?? []) out.push({ kind: "pin", subject: `${p.name}@${p.to}`, from: p.from, reason: p.reason })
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
  for (const p of review.peers ?? []) out.push({ kind: "peer", subject: `${p.dependency}@${p.version}`, peer: { name: p.peer, range: p.range, projectVersion: p.projectVersion }, reason: p.reason })
  return out
}

function crossingReview(review) {
  const jumps = review.jumps.reduce((n, j) => n + j.packages.length, 0)
  const carried = new Set(review.left.filter((c) => c.reason).map((c) => `${c.dependency}@${c.version}`)).size
  return { updated: review.updates.length + jumps, cvesBefore: review.cves.before, ...(review.cves.after ? { cvesAfter: review.cves.after } : {}), carried, jumps }
}

// An import as the store writes it. A 0.8.0 import keeps the review's figures only, a 0.7.0 one reads no crossing, a 0.4.0
// one records neither the key nor whether the archive passed, a refusal at the signature reads nothing of the manifest, and
// one at the archive check keeps the sha256 it measured. `sealedBy` names the version that sealed the archive, `problem` the
// rule a review kept out broke.
function importOf({ id, user, project, ecosystem = "npm", file, packages, review, size, sealedAt, outcome = "complete", version = "0.9.0", sealedBy = version, refusedBy = "signature", received, problem }) {
  const createdAt = iso(id)
  const root = ecosystem === "pip" ? "packages/pip/" : "packages/npm/"
  const folder = `${createdAt.slice(0, 10)}-${project ?? file.replace(/\.tar\.gz$/, "")}/`
  const archiveKey = `${root}${folder}${file}`
  const archiveSha = sha(`report-${id}`)
  const n = (state) => packages.filter((p) => p.state === state).length
  const refused = outcome === "refused"
  const unread = refused && refusedBy === "signature"
  const keeps = version === "0.9.0" && !unread && review
  const oldest = version === "0.4.0"
  const crossed = ["0.8.0", "0.9.0"].includes(version) && project && !unread
  const measured = received ?? (version === "0.9.0" && !refused ? archiveSha : undefined)
  const reason = !refused ? "" : unread ? "the manifest is signed by another key" : `archive sha256 ${measured} differs from the manifest's ${archiveSha}`
  const report = {
    outcome, reason, unencrypted: false, importVersion: version,
    archive: { file, sha256: unread ? "" : archiveSha, size: unread ? 0 : size },
    toolVersion: unread ? "" : sealedBy, analysisId: "20261120T083000Z",
    ...(ecosystem === "pip" ? { ecosystem: "pip" } : {}),
    target: ecosystem === "pip" ? { os: "linux", cpu: "x86_64", libc: "", node: "", pnpmVer: "", python: "3.11.2", glibc: "2.28" } : { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "12.3.4" },
    nexus: { url: "http://127.0.0.1:18093", repository: ecosystem === "pip" ? "pypi-internal" : "npm-internal" },
    counts: { published: n("published"), present: n("present"), failed: n("failed") },
    packages, ...(oldest ? {} : { archiveChecked: !refused, publicKeySha256: sha(`report-key-${user}`) }), ...(measured ? { receivedSha256: measured } : {}),
    ...(crossed ? { crossing: { project, sealedAt, packages: packages.length, ...(review ? { review: crossingReview(review) } : {}) } } : {}),
  }
  const queuedAt = later(createdAt, 0)
  return {
    record: {
      formatVersion: 1, id, user, createdAt,
      archive: { key: archiveKey, etag: `"${sha(archiveKey).slice(0, 32)}"`, size },
      manifest: { key: `${root}${folder}manifest.json`, etag: `"${sha(`${archiveKey}m`).slice(0, 32)}"`, size: 4_200 },
      signature: { key: `${root}${folder}manifest.json.sig`, etag: `"${sha(`${archiveKey}s`).slice(0, 32)}"`, size: 64 },
      expectedSha256: archiveSha,
      attempts: [{ n: 1, status: "ended", queuedAt, startedAt: later(queuedAt, 1), endedAt: later(queuedAt, 11), outcome, report, ...(outcome === "complete" ? { removal: { removed: true, reason: "" } } : {}) }],
      ...(problem ? { kept: { review: false, problem, carried: [] } } : keeps ? { kept: { review: true, carried: carriedOf(review), ...(review.signalsChecked ? { signalsChecked: true } : {}) } } : {}),
    },
    review: keeps && !problem ? { project, ...review } : undefined,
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
    review: { cveDatabase: "2026-11-22", cves: { before: zero, after: zero }, updates: [], kept: [], jumps: [], left: [], unchanged: 3, signalsChecked: signalsChecked("pypi.org") },
  })

const family = (name, moves, reason) => ({ family: name, packages: moves.map(([n, from, to]) => ({ name: n, from, to })), reason })

const MISSING_REASON = "The vendor publishes the receipt fonts on its own portal only; the kiosk team brings them across on the signed media of each terminal image."

// Signals as the review signs them. Package names are public; accounts, dates and reasons are made up.
const SEEN = "2026-11-24"
const NPM_REGISTRY = { kind: "registry", host: "registry.npmjs.org" }
const signalsChecked = (registry = "registry.npmjs.org") => ({ day: SEEN, registry, osv: "api.osv.dev", lists: [`npm 2026-11-20 sha256:${sha("npm list")}`] })
const runOf = (from, to, count, firstDate, lastDate, publisher, repository) => ({ from, to, count, firstDate, lastDate, publisher, ...(repository ? { repository, workflow: ".github/workflows/release.yml" } : {}) })
const newPublisher = (publisher, earlier) => ({ kind: "new-publisher", seen: SEEN, source: NPM_REGISTRY, facts: { publisher, published: "2026-11-21T09:00:00Z", earlier, earlierCount: earlier.length } })
const provenanceGone = (version, repository) => ({ kind: "provenance-gone", seen: SEEN, source: NPM_REGISTRY, facts: { attested: false, before: { version, published: "2026-10-14T08:00:00Z", repository, workflow: ".github/workflows/release.yml", ref: `refs/tags/v${version}`, statement: sha(`statement ${version}`), logIndex: 152734901 } } })
const installScript = (script, command, previous) => ({ kind: "install-script", seen: SEEN, source: NPM_REGISTRY, facts: { script, command, previous } })
// A shipped package whose facts were not read: signed with no signal and no reason.
const notRead = (name, version, facts) => ({ name, version, signals: [], notRead: facts, reason: "" })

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
      added: [
        { name: "react-beautiful-dnd", version: "13.1.1" },
        { name: "zod", version: "3.25.76" },
        { name: "qrcode.react", version: "4.2.0" },
        ...["css-box-model", "memoize-one", "raf-schd", "redux", "use-memo-one"].map((name, i) => ({ name, version: `${i + 1}.${i}.0`, via: "react-beautiful-dnd" })),
      ],
      peers: [{ dependency: "react-beautiful-dnd", version: "13.1.1", peer: "react", range: "^16.8.5 || ^17.0.0 || ^18.0.0", projectVersion: "19.2.0", reason: "The drag and drop of the order queue runs on React 19 in the kiosk test suite; the maintainers archived the package before React 19 shipped." }],
      missing: [{ dependency: "@northwind/receipt-fonts", version: "2.4.0", registry: "registry.npmjs.org", reason: MISSING_REASON }],
      signalsChecked: signalsChecked(),
      signals: [
        { name: "@floating-ui/dom", version: "1.7.4", path: ["@floating-ui/react"], signals: [provenanceGone("1.7.3", "github.com/floating-ui/floating-ui"), newPublisher("fui-release", [runOf("1.0.0", "1.4.0", 24, "2022-06-01", "2023-06-20", "floating-ui-bot"), runOf("1.5.0", "1.7.3", 34, "2023-07-03", "2026-10-14", "floating-ui-bot", "github.com/floating-ui/floating-ui")])], reason: "The project moved its releases to a new npm account on 27 Oct, said in its repository's release notes. The tarball matches the git tag v1.7.4 file for file." },
        { name: "form-data", version: "4.0.4", signals: [provenanceGone("4.0.3", "github.com/form-data/form-data")], reason: "This version fixes a critical CVE. The maintainer published it by hand during a CI outage, as the release notes say." },
        { name: "axios", version: "1.12.2", signals: [newPublisher("axios-ci", [runOf("1.0.0", "1.12.1", 61, "2022-10-04", "2026-09-30", "jasonsaayman")])], reason: "Attested from the same repository and workflow as 1.12.1. The new account is the project's release bot." },
        { name: "ws", version: "8.18.3", signals: [installScript("install", "node-gyp-build", "8.13.0")], reason: "It builds the optional bufferutil binding and falls back to JavaScript when the build fails. Our build agents run no install script." },
        { name: "postcss-nested", version: "7.0.3", path: ["tailwindcss"], signals: [installScript("postinstall", "node ./scripts/check.js", "7.0.2")], reason: "Build-time only, through tailwindcss." },
        notRead("left-pad", "1.3.0", ["attestation of 1.3.0"]),
      ],
      pins: [{ name: "tar-fs", from: "2.1.4", to: "2.1.1", path: ["puppeteer", "@puppeteer/browsers"], reason: "Held to the earlier publisher's last version until the new account is explained." }],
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
      added: [
        ...Array.from({ length: 50 }, (_, i) => ({ name: long(i + 100), version: "5.6.7-beta.20261127.123456789" })),
        ...Array.from({ length: 40 }, (_, i) => ({ name: long(i + 150), version: "0.0.1-alpha.20261127.987654321", via: long(100) })),
      ],
      peers: Array.from({ length: 3 }, (_, i) => ({
        dependency: long(100 + i), version: "5.6.7-beta.20261127.123456789", peer: long(190 + i),
        range: "^16.8.5-rc.20261127 || ^17.0.0-rc.20261127 || ^18.0.0-rc.20261127 || >=18.3.1-canary.20261127.123456 <19.0.0-0", projectVersion: "19.2.0-rc.20261127.987654321", reason: reason(40 + i),
      })),
      // The most an analysis leaves out, at the longest name, version and host the signed list keeps.
      missing: Array.from({ length: 10 }, (_, i) => ({
        dependency: i === 0 ? `@${"s".repeat(100)}/${"n".repeat(112)}` : long(200 + i),
        version: `1.0.0-${"a".repeat(57)}${i}`,
        registry: `${"h".repeat(63)}.${"o".repeat(63)}.${"s".repeat(63)}.${"t".repeat(61)}:8443`,
        reason: reason(50 + i),
      })),
      // 150 signalled packages: a 214-byte scoped name, a 64-character version, a 100-character account, a 200-character script.
      signalsChecked: signalsChecked(),
      signals: Array.from({ length: 150 }, (_, i) => ({
        name: i === 0 ? `@${"s".repeat(100)}/${"n".repeat(112)}` : long(300 + i),
        version: i === 0 ? `1.0.0-${"a".repeat(58)}` : "3.901.0",
        ...(i % 2 ? { path: [long(100), long(101)] } : {}),
        signals: [
          newPublisher(i === 0 ? `release-${"a".repeat(92)}` : "procurement-release-bot", [runOf("0.1.0", "3.900.0", 412, "2019-01-01", "2026-10-30", "procurement-team", "github.com/procurement/monorepo")]),
          ...(i < 40 ? [provenanceGone("3.900.0", "github.com/procurement/monorepo")] : []),
          ...(i < 10 ? [installScript("postinstall", `node ./scripts/${"x".repeat(170)}.js --verify`.slice(0, 200), "3.900.0")] : []),
        ],
        reason: reason(60 + i),
      })),
    },
  })
}

const failing = (total, failed) =>
  npmPackages(total, 0).map((p, i) => (i < failed ? { ...p, state: "failed", reason: "Nexus answered 502", kind: "nexus" } : p))

const smallReview = (i) => ({
  cveDatabase: "2026-11-20",
  cves: { before: vec(i % 3, 5 + (i % 7), 9, 2, i % 9 === 4 ? 3 : 0), after: vec(0, 1 + (i % 2), 3 + (i % 11 === 6 ? 12 : 0), 1, i % 9 === 4 ? 1 : 0) },
  updates: [], kept: [],
  jumps: i % 4 === 0 ? [family("React 19", [["react", "18.3.1", "19.2.0"], ["react-dom", "18.3.1", "19.2.0"]], "The new router needs React 19. On staging since 14 Nov, no regression in the kiosk flows.")] : [],
  left: i % 3 === 0 ? [{ dependency: "xlsx", version: "0.18.5", id: "CVE-2023-30533", severity: "HIGH", package: "xlsx", fixedIn: "", reason: "We only parse spreadsheets our own export writes. SheetJS ships its fixed versions outside the npm registry." }] : [],
  unchanged: 10,
})

// November: every result, by four users besides the reports above, with a record shaped as 0.7.0 and one as 0.8.0 wrote them.
const november = () => [
  importOf({ id: "20261118T101500Z-e0000011", user: "ines.haddad", project: "search-indexer", file: "search-indexer-2026-11-18.tar.gz", size: 4_200_000, sealedAt: "2026-11-17T16:00:00Z", packages: npmPackages(412, 20), review: smallReview(1) }),
  importOf({ id: "20261117T141000Z-e0000012", user: "karim.benali", project: "admin-console", file: "admin-console-2026-11-17.tar.gz", size: 9_100_000, sealedAt: "2026-11-16T16:00:00Z", packages: failing(860, 3).map((p, i) => (i === 0 ? { ...p, reason: "Nexus answered 413", nexusStatus: 413 } : p)), review: smallReview(4), outcome: "incomplete" }),
  importOf({ id: "20261116T093000Z-e0000013", user: "karim.benali", file: "pdf-renderer-2026-11-16.tar.gz", size: 1_000_000, packages: [], outcome: "refused" }),
  importOf({ id: "20261112T110000Z-e0000014", user: "m.lefevre-ext", project: "docs-site", file: "docs-site-2026-11-12.tar.gz", size: 2_000_000, sealedAt: "2026-11-11T16:00:00Z", packages: npmPackages(318, 0).map((p, i) => (i < 40 ? p : { ...p, state: "pending" })), review: smallReview(2), outcome: "cancelled" }),
  importOf({ id: "20261111T080000Z-e0000015", user: "m.lefevre-ext", project: "data-pipeline", ecosystem: "pip", file: "data-pipeline-2026-11-11.tar.gz", size: 3_000_000, sealedAt: "2026-11-10T16:00:00Z", packages: npmPackages(150, 0).map((p, i) => (i < 90 ? p : { ...p, state: "failed", reason: "interrupted", kind: "interrupted" })), review: smallReview(5), outcome: "interrupted" }),
  importOf({ id: "20261125T120000Z-e0000016", user: "ines.haddad", file: "warehouse-scanner.tar.gz", size: 600_000, packages: npmPackages(88, 0), version: "0.7.0" }),
  importOf({ id: "20261128T120000Z-e0000017", user: "ines.haddad", project: "kiosk-ui", file: "kiosk-ui-2026-11-28.tar.gz", size: 19_640_000, sealedAt: "2026-11-27T16:00:00Z", packages: npmPackages(1107, 40), review: smallReview(0), version: "0.8.0" }),
]

// The report's other states, read by bob: records as sealift 0.7.0 and 0.4.0 wrote them, an archive of 0.8.0 that a 0.7.0
// import did not record, a review kept out and a refusal at the archive check.
export const STATE_IDS = {
  old: "20261120T101500Z-e0000021",
  oldWorst: "20261121T081200Z-e0000022",
  notRecorded: "20261122T091000Z-e0000023",
  oldest: "20261119T090000Z-e0000024",
  keptOut: "20261123T140000Z-e0000025",
  refusedArchive: "20261124T160000Z-e0000026",
  running: "20261126T120000Z-e0000027",
  notRead: "20261125T110000Z-e0000028",
}

const states = () => [
  importOf({ id: STATE_IDS.old, user: "lea.martin", file: "web-portal-2026-11-19.tar.gz", size: 100_400_000, packages: npmPackages(1284, 13), version: "0.7.0" }),
  importOf({ id: STATE_IDS.oldWorst, user: LONG_USER, ecosystem: "pip", file: LONG_FILE, size: 9_999_999_999, packages: npmPackages(1300, 300), version: "0.7.0" }),
  importOf({ id: STATE_IDS.notRecorded, user: "lea.martin", file: "billing-api-2026-11-21.tar.gz", size: 4_096_000, packages: npmPackages(212, 0), version: "0.7.0", sealedBy: "0.8.0" }),
  importOf({ id: STATE_IDS.oldest, user: "lea.martin", file: "web-portal-2026-11-18.tar.gz", size: 99_100_000, packages: npmPackages(1279, 0), version: "0.4.0" }),
  importOf({ id: STATE_IDS.keptOut, user: "lea.martin", project: "billing-api", file: "billing-api-2026-11-22.tar.gz", size: 4_100_000, sealedAt: "2026-11-22T16:00:00Z", packages: npmPackages(212, 4), review: smallReview(3), problem: "review.left[2].reason is longer than 4096 characters" }),
  importOf({
    id: STATE_IDS.notRead, user: "lea.martin", project: "billing-ui", file: "billing-ui-2026-11-25.tar.gz", size: 12_400_000, sealedAt: "2026-11-25T07:00:00Z", packages: npmPackages(180, 0),
    review: {
      cveDatabase: "2026-11-24", cves: { before: zero, after: zero }, updates: [], kept: [], jumps: [], left: [], unchanged: 12, signalsChecked: signalsChecked(),
      signals: [notRead("is-number", "7.0.0", ["attestation of 7.0.0"]), notRead("left-pad", "1.3.0", ["attestation of 1.2.9", "dates of earlier versions"])],
    },
  }),
  importOf({ id: STATE_IDS.refusedArchive, user: "lea.martin", project: "web-portal", file: "web-portal-2026-11-24.tar.gz", size: 101_200_000, sealedAt: "2026-11-24T08:00:00Z", packages: [], review: smallReview(6), outcome: "refused", refusedBy: "archive", received: sha("bytes changed on the way") }),
]

// July: 60 imports, the longest names and a 58-character username among them; August holds none.
const july = () =>
  Array.from({ length: 60 }, (_, i) => {
    const day = String(2 + (i % 26)).padStart(2, "0")
    const stamp = `202607${day}T${String(9 + (i % 5)).padStart(2, "0")}${String(i % 60).padStart(2, "0")}00Z-f00000${String(i).padStart(2, "0")}`
    const user = ["lea.martin", "ines.haddad", "karim.benali", "m.lefevre-ext", LONG_USER][i % 5]
    const project = ["customer-onboarding-document-verification-service", "web-portal", "Charset_Normalizer-mirror", "search-indexer"][i % 4]
    const outcome = i % 10 === 3 ? "incomplete" : i % 10 === 7 ? "refused" : "complete"
    return importOf({
      id: stamp, user, project: outcome === "refused" ? undefined : project, file: outcome === "refused" && i === 7 ? LONG_FILE : `${project}-2026-07-${day}.tar.gz`, size: 1_000_000 + i,
      sealedAt: `2026-07-${day}T06:00:00Z`, packages: outcome === "incomplete" ? failing(12 + i, 2) : outcome === "refused" ? [] : npmPackages(12 + i, 2), review: outcome === "refused" ? undefined : smallReview(i), outcome,
    })
  })

/** Writes every report's record and kept review under the data directory, as the store keeps them. */
export function seedReports(data) {
  for (const { record, review } of [usual(), quiet(), loaded(), worst(), ...november(), ...states(), ...july()]) {
    const folder = join(data, "imports", record.user, record.id)
    mkdirSync(folder, { recursive: true })
    if (review) writeFileSync(join(folder, "review.json"), `${JSON.stringify(review)}\n`, { mode: 0o600 })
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

// An import the server would mark interrupted at its start, answered as the contract shapes it while it runs.
const running = () => ({
  id: STATE_IDS.running, importer: "lea.martin", createdAt: iso(STATE_IDS.running), outcome: "running", ecosystem: "npm",
  folder: "2026-11-26-web-portal/", file: "web-portal-2026-11-26.tar.gz", repository: "npm-internal", packages: { inNexus: 412, total: 1284 }, missing: [],
  crossing: { project: "web-portal", sealedAt: "2026-11-26T08:00:00Z", packages: 1284 }, sealedBy: "0.9.0", importedBy: "0.9.0",
  archive: { size: 101_300_000, sha256: sha("running"), receivedSha256: sha("running") },
  checks: { signature: "passed", archive: "passed", packages: "not-checked", publicKeySha256: sha("report-key-lea.martin") },
  review: {
    state: "kept", cveDatabase: "2026-11-25",
    figures: { updated: 2, cvesBefore: vec(0, 3, 4, 1), cvesAfter: vec(0, 1, 2, 1), carried: 0, jumps: 0 },
    signed: { updates: USUAL_UPDATES.slice(0, 2), kept: [], jumps: [], left: [], unchanged: 40, yanked: [] },
  },
})
const answer = (path, body) => (page) => page.route(`**/api${path}`, (r) => r.fulfill({ json: body() }))

const USUAL = at("lea.martin", REPORT_IDS.usual)
const LOADED = at("lea.martin", REPORT_IDS.loaded)
const WORST = at(LONG_USER, REPORT_IDS.worst)
const OLD = at("lea.martin", STATE_IDS.old)
const INCOMPLETE = at("karim.benali", "20261117T141000Z-e0000012")
const REFUSED_ARCHIVE = at("lea.martin", STATE_IDS.refusedArchive)
const NOWHERE = at("bob", "20261126T000000Z-0000dead")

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
    { path: WORST, user: "bob", ready: "Integrity", widths: [1024, 1280], open: { role: "button", name: "Show all 90", opens: { role: "button", name: "Show fewer" } } },
    { path: WORST, user: "bob", name: "signals", ready: "Integrity", widths: [1024, 1280], open: { role: "button", name: "Show all 150 packages", opens: { role: "button", name: "Show fewer" } } },
    { path: LOADED, user: "bob", name: "evidence", ready: "Integrity", open: { role: "button", name: "Evidence for @floating-ui/dom", opens: { role: "columnheader", name: "Published by" } } },
    { path: OLD, user: "bob", name: "equal", before: paste(states()[0].archiveSha), ready: "Not carried by this archive", open: { role: "button", name: "Compare", opens: { role: "textbox", name: "Compare with the connected side" } } },
    { path: OLD, user: "bob", ready: "Not carried by this archive", open: { role: "button", name: "What these checks mean", said: "A fingerprint of the file. One changed byte gives another one." } },
    { path: OLD, user: "bob", ready: "Not carried by this archive", grant: ["clipboard-read", "clipboard-write"], open: { role: "button", name: "Copy link", said: "Copied" } },
    { path: at(LONG_USER, STATE_IDS.oldWorst), user: "bob", ready: "Not carried by this archive" },
    { path: at("lea.martin", STATE_IDS.notRecorded), user: "bob", ready: "Not recorded by this import" },
    { path: at("ines.haddad", "20261128T120000Z-e0000017"), user: "bob", ready: "Not recorded by this import" },
    { path: at("lea.martin", STATE_IDS.oldest), user: "bob", ready: "Not carried by this archive" },
    { path: at("lea.martin", STATE_IDS.keptOut), user: "bob", ready: "The signed review could not be read" },
    { path: at("lea.martin", STATE_IDS.notRead), user: "bob", ready: "Signals not available for 2 packages" },
    { path: INCOMPLETE, user: "bob", ready: "3 packages not in Nexus", open: { role: "button", name: "What a CVE is", opens: { role: "link", name: "Read more" } } },
    { path: INCOMPLETE, user: "karim.benali", name: "importer", ready: "Open the import" },
    { path: at("karim.benali", "20261116T093000Z-e0000013"), user: "bob", ready: "the manifest is signed by another key" },
    { path: REFUSED_ARCHIVE, user: "bob", name: "equal", before: paste(sha("bytes changed on the way")), ready: "Not read", open: { role: "button", name: "Compare", opens: { role: "textbox", name: "Compare with the connected side" } } },
    { path: at("lea.martin", STATE_IDS.running), user: "bob", before: answer(at("lea.martin", STATE_IDS.running), running), ready: "in Nexus so far" },
    { path: NOWHERE, user: "bob", ready: "Open the audit", widths: [1280] },
    { path: NOWHERE, user: "bob", name: "focus", ready: "Open the audit", widths: [1024], focus: { role: "link", name: "Open the audit" } },
  ],
  phone: [{ path: WORST, user: "bob", ready: "Integrity" }, { path: "/", user: "alice", ready: "who brought what" }],
}

const monthName = (d) => new Intl.DateTimeFormat("en-GB", { month: "long", year: "numeric" }).format(d)
const now = new Date()
const NOVEMBER = "/audit?month=2026-11"
const USUAL_CROSSING = /^web-portal · 26 Nov/
const KIOSK_CARRIED = "6 known CVEs, 15 major jumps, 1 peer conflict, 1 dependency not in the archive, 6 signals, 1 pin"

// The audit, read by bob. The current month's state visits the bare address, whatever the run's month holds; the others
// sit in fixed months: November with every result, August empty, July with 60 imports.
export const AUDIT = {
  routes: [
    { path: "/audit", user: "bob", name: "now", ready: "Export CSV", hover: { role: "button", name: monthName(new Date(now.getFullYear(), now.getMonth() + 1, 1)) } },
    { path: NOVEMBER, user: "bob", name: "hover", ready: "warehouse-scanner.tar.gz", hover: { role: "link", name: USUAL_CROSSING } },
    { path: NOVEMBER, user: "bob", name: "focus", ready: "warehouse-scanner.tar.gz", widths: [1024], focus: { role: "link", name: USUAL_CROSSING } },
    { path: NOVEMBER, user: "bob", ready: "warehouse-scanner.tar.gz", open: { role: "button", name: "What a CVE is", opens: { role: "link", name: "Read more" } } },
    { path: NOVEMBER, user: "bob", ready: "warehouse-scanner.tar.gz", open: { role: "button", name: "1 known CVE", said: "Dev dependency, runs at build time on our own HTML" } },
    { path: NOVEMBER, user: "bob", ready: "warehouse-scanner.tar.gz", open: { role: "button", name: KIOSK_CARRIED, said: "peer conflict · react ^16.8.5 || ^17.0.0 || ^18.0.0, project 19.2.0" } },
    { path: NOVEMBER, user: "bob", name: "left out", ready: "warehouse-scanner.tar.gz", open: { role: "button", name: KIOSK_CARRIED, said: MISSING_REASON } },
    { path: NOVEMBER, user: "bob", name: "signals", ready: "Signals not checked", open: { role: "button", name: KIOSK_CARRIED, said: ["pin · the resolve would have taken 2.1.4", "by axios-ci"] } },
    { path: "/audit?month=2026-08", user: "bob", ready: "Nothing crossed this month" },
    { path: "/audit?month=2026-07", user: "bob", name: "scrolled", ready: "Export CSV", scroll: 0.5, sticky: true },
  ],
  phone: [{ path: NOVEMBER, user: "bob", ready: "2 major jumps, carried CVEs not recorded" }],
}
