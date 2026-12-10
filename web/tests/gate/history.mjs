// A project's crossings with what each row carries: a sealed one its archive's size, a failed one its cause on one
// line, and the npm Review's version list with each version's CVE ids. `seed` writes both projects as the store
// writes them; the sealed export is signed with the volume's key, so its files open without the replaced-key block.
// Package names and CVE ids are public; express 4.19.2's 40 findings are made up for the worst case.

import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"

const TARGET = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "10.34.5" }
const ZERO = [0, 0, 0, 0, 0]
const INTEGRITY = `sha512-${"A".repeat(86)}==`
const sha = (text) => createHash("sha256").update(text).digest("hex")

function writer(root, project) {
  return (path, content) => {
    const file = join(root, "projects", project, path)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, typeof content === "string" ? content : JSON.stringify(content, null, 2))
  }
}

function project(write, id, name, dependencies) {
  const manifest = JSON.stringify({ name, dependencies }, null, 2)
  write("package.json", manifest)
  write("project.json", { id, name, target: TARGET, createdAt: "2026-12-01T09:00:00Z", manifestSha256: sha(manifest) })
}

// The crossings: sealed with a 96.5 MB archive, sealing stopped on a registry that did not answer, and an
// analysis stopped on a pnpm error whose first line runs to 600 characters.
const HISTORY = "history"
const PEER_ERROR = `pnpm install: exit status 1: ERR_PNPM_PEER_DEP_ISSUES Unmet peer dependencies ${Array.from({ length: 12 }, (_, i) => `@typescript-eslint/eslint-plugin-${i} needs @typescript-eslint/parser@^8.0.0`).join(", ")}`.slice(0, 600)

function seedHistory(root) {
  const write = writer(root, HISTORY)
  project(write, HISTORY, "checkout-service", { express: "4.18.2" })
  const analysed = (id, status) => write(`analyses/${id}/status.json`, { pnpmVersion: "10.34.5", trivyVersion: "0.76.2", trivyDbDate: "2026-12-01T06:12:00Z", ...status })

  analysed("20261201T091500Z", { state: "done" })
  const privateKey = createPrivateKey(readFileSync(join(root, "private", "signing-key.pem")))
  const publicKeySha256 = sha(createPublicKey(privateKey).export({ type: "spki", format: "der" }))
  const archive = "checkout-service 20261201T092000Z"
  const body = JSON.stringify(
    { formatVersion: 1, toolVersion: "0.13.0", analysisId: "20261201T091500Z", createdAt: "2026-12-01T09:20:00Z", target: TARGET, archive: { sha256: sha(archive), size: 101187584 }, packages: [] },
    null,
    2,
  )
  const sealed = "exports/20261201T092000Z"
  write(`${sealed}/packages_npm.tar.gz`, archive)
  write(`${sealed}/manifest.json`, body)
  write(`${sealed}/manifest.json.sig`, JSON.stringify({ algorithm: "ed25519", publicKeySha256, signature: sign(null, Buffer.from(body), privateKey).toString("base64") }, null, 2) + "\n")
  write(`${sealed}/summary.md`, "# checkout-service\n")

  analysed("20261203T101500Z", { state: "done" })
  write("exports/20261203T102000Z/status.json", {
    state: "failed",
    analysisId: "20261203T101500Z",
    steps: [
      { name: "package-list", state: "done", durationMs: 40 },
      { name: "download", state: "failed", durationMs: 30000, error: "download express@4.21.2: GET https://registry.npmjs.org/express/-/express-4.21.2.tgz: dial tcp 104.16.0.35:443: i/o timeout\nretried 3 times" },
    ],
  })

  analysed("20261205T101500Z", { state: "failed", steps: [{ name: "resolve-project", state: "failed", error: `${PEER_ERROR}\nthe rest of pnpm's output` }] })
}

// express's versions: the current one with 3 findings, 4.19.2 with 40 (a GHSA id and a CVE id first, the widest
// pair a row names), 4.20.0 with one and
// the proposed 4.21.2 with none.
const CVE_IDS = "cve-ids"
const ANALYSIS = "20261206T101500Z"
const finding = (id, severity, version) => ({ id, severity, package: `express@${version}`, fixedIn: "4.21.2" })
const counted = (cves) => ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"].map((s) => new Set(cves.filter((c) => c.severity === s).map((c) => c.id)).size)
const CURRENT = [finding("CVE-2024-45590", "HIGH", "4.18.2"), finding("CVE-2024-29041", "MEDIUM", "4.18.2"), finding("CVE-2024-43796", "MEDIUM", "4.18.2")]
const WORST = [
  finding("GHSA-2fx7-6rpj-5w4c", "CRITICAL", "4.19.2"),
  finding("CVE-2024-47764", "CRITICAL", "4.19.2"),
  ...Array.from({ length: 38 }, (_, i) => finding(`CVE-2025-${String(48916 + i)}`, i < 10 ? "HIGH" : "MEDIUM", "4.19.2")),
]
const ONE = [finding("CVE-2024-43796", "MEDIUM", "4.20.0")]

function seedCveIds(root) {
  const write = writer(root, CVE_IDS)
  project(write, CVE_IDS, "storefront", { express: "4.18.2" })
  const candidate = (version, cves) => ({ version, vector: counted(cves), cves, signals: [], key: true, resolved: true, published: "2026-10-01T09:00:00Z" })
  const result = (after) => ({
    target: TARGET,
    before: counted(CURRENT),
    after,
    dependencies: [{ name: "express", current: "4.18.2", best: "4.21.2", vector: counted(CURRENT), cves: CURRENT, candidates: [candidate("4.19.2", WORST), candidate("4.20.0", ONE), candidate("4.21.2", [])] }],
    warnings: [],
  })
  write(`analyses/${ANALYSIS}/status.json`, { state: "done", pnpmVersion: "10.34.5", trivyVersion: "0.76.2", trivyDbDate: "2026-12-06T06:12:00Z" })
  write(`analyses/${ANALYSIS}/candidates.json`, JSON.stringify(result(null), null, 2))
  write(`analyses/${ANALYSIS}/ranking.json`, JSON.stringify(result(ZERO), null, 2))
  write(`analyses/${ANALYSIS}/candidates/express@4.21.2/pnpm-lock.yaml`, `lockfileVersion: '9.0'\npackages:\n  'express@4.21.2':\n    resolution: {integrity: ${INTEGRITY}}\n`)
}

export function seed(root) {
  seedHistory(root)
  seedCveIds(root)
}

// Runs in the page: each crossing's line under its name stays one line, whatever its cause's length.
const crossingLinesHold = () => {
  const found = []
  const lines = [...document.querySelectorAll("ol[aria-label=Crossings] h3 + p")]
  if (lines.length !== 3) found.push(`${lines.length} crossing lines, want 3`)
  for (const line of lines) {
    const height = line.getBoundingClientRect().height
    if (height > 28) found.push(`"${line.textContent.slice(0, 60)}" is ${Math.round(height)}px tall, more than one line`)
    if (line.scrollWidth > line.clientWidth + 1) found.push(`"${line.textContent.slice(0, 60)}" overflows its row`)
  }
  return found
}

// Runs in the page: a version's CVE ids sit on one line inside their column, and a row with them is as tall as one without.
const idsKeepTheRow = () => {
  const found = []
  const group = document.querySelector("[role=radiogroup]")
  const rows = group ? [...group.querySelectorAll("label")] : []
  const ids = group ? [...group.querySelectorAll("[data-cve-ids]")] : []
  if (ids.length < 3) found.push(`${ids.length} versions name their CVE ids, want 3`)
  for (const line of ids) {
    if (line.getBoundingClientRect().height > 17) found.push(`"${line.textContent}" wraps`)
    const right = Math.max(...[...line.children].map((id) => id.getBoundingClientRect().right))
    if (right > line.parentElement.getBoundingClientRect().right + 1) found.push(`"${line.textContent}" runs out of its column`)
  }
  const heights = new Set(rows.map((row) => Math.round(row.getBoundingClientRect().height)))
  if (heights.size > 1) found.push(`version rows of ${[...heights].join(", ")}px, want one height`)
  return found
}

const button = (name) => ({ role: "button", name })

export const routes = [`/projects/${HISTORY}`]

export const states = [
  { path: `/projects/${HISTORY}`, name: "a sealed, a sealing stopped and an analysis stopped", ready: "No answer from registry.npmjs.org", measure: crossingLinesHold },
  // Folded, the sealed row says its archive's size on its own line.
  { path: `/projects/${HISTORY}`, name: "the sealed crossing folded", click: [button("4 files")], ready: "96.5 MB", measure: crossingLinesHold },
  {
    path: `/crossings/${CVE_IDS}`,
    name: "npm versions with their CVE ids",
    click: [button(/^1 package updated/), button("Versions of express")],
    ready: "GHSA-2fx7-6rpj-5w4c",
    measure: idsKeepTheRow,
  },
]
