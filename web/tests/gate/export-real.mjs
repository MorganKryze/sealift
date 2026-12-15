// An npm export driven through the screens against the gate's own server: the project's page, Review, Seal, then
// the three files to carry, each downloaded through its link. The gate's pnpm and Trivy are stand-ins, so no
// analysis runs: `seed` writes a finished one as the store keeps it, with each version's pnpm-lock.yaml naming the
// integrity of the tarballs below and every scan empty. The export itself is the server's own job: `serves` lets
// the stand-in upstream answer as the npm registry with those tarballs and as OSV with no entry for them. The
// downloads are then read as the import reads them: the signature against the key GET /api/signing-key publishes,
// the archive against the manifest's sha256 and size, and each of its files against the manifest's sha512.

import { createHash, createPublicKey, verify } from "node:crypto"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { crc32, gunzipSync } from "node:zlib"

const PROJECT = "tide-gauge"
const ANALYSIS = "20261201T091500Z"
const CREATED = "2026-12-01T09:14:00Z"
const DATABASE = "2026-12-01T06:12:00Z"
const PUBLISHED = "2026-10-01T09:00:00Z"
const TARGET = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "10.34.5" }
const ZERO = [0, 0, 0, 0, 0]
const CHECKED = { day: "2026-12-01", registry: "registry.npmjs.org", osv: "api.osv.dev", lists: ["npm 2026-11-30 sha256:" + "a".repeat(64)] }

// Each direct dependency moves to its patch or minor release, so the review asks no reason. Both trees hold
// @harbour/units, which ships once; sea-level 3.2.1 publishes with a publishConfig the export strips.
const DEPENDENCIES = [
  { name: "sea-level", current: "3.2.0", best: "3.2.1" },
  { name: "tide-format", current: "1.0.2", best: "1.1.0" },
]
const LOCKS = {
  "sea-level@3.2.0": ["sea-level@3.2.0", "@harbour/units@2.0.0"],
  "sea-level@3.2.1": ["sea-level@3.2.1", "@harbour/units@2.0.1"],
  "tide-format@1.0.2": ["tide-format@1.0.2", "@harbour/units@2.0.0"],
  "tide-format@1.1.0": ["tide-format@1.1.0", "@harbour/units@2.0.1"],
}
const SHIPS = [
  { key: "@harbour/units@2.0.1", file: "harbour-units-2.0.1.tgz", stripped: false },
  { key: "sea-level@3.2.1", file: "sea-level-3.2.1.tgz", stripped: true },
  { key: "tide-format@1.1.0", file: "tide-format-1.1.0.tgz", stripped: false },
]
const PUBLISH_CONFIG = { "sea-level@3.2.1": { registry: "https://npm.example.com/" } }
const CARRY = ["packages_npm.tar.gz", "manifest.json", "manifest.json.sig"]

const split = (key) => {
  const at = key.lastIndexOf("@")
  return { name: key.slice(0, at), version: key.slice(at + 1) }
}

// A ustar header for one regular file, as npm pack writes them: mode 644, owner 0, mtime 0.
function header(name, size) {
  const h = Buffer.alloc(512)
  h.write(name, 0)
  h.write("0000644\0", 100)
  h.write("0000000\0", 108)
  h.write("0000000\0", 116)
  h.write(`${size.toString(8).padStart(11, "0")}\0`, 124)
  h.write("00000000000\0", 136)
  h.write("        ", 148)
  h.write("0", 156)
  h.write("ustar\u000000", 257)
  h.write(`${h.reduce((sum, b) => sum + b, 0).toString(8).padStart(6, "0")}\0 `, 148)
  return h
}
const tar = (files) =>
  Buffer.concat([...files.flatMap(([name, body]) => [header(name, body.length), body, Buffer.alloc((512 - (body.length % 512)) % 512)]), Buffer.alloc(1024)])

// gzip with one stored deflate block, so the bytes depend on this file alone and never on the zlib the seed's
// process and the gate's process each load.
function gzipStored(data) {
  if (data.length > 0xffff) throw new Error(`a stored block holds 65,535 bytes, got ${data.length}`)
  const block = Buffer.alloc(5)
  block.writeUInt8(1, 0)
  block.writeUInt16LE(data.length, 1)
  block.writeUInt16LE(~data.length & 0xffff, 3)
  const tail = Buffer.alloc(8)
  tail.writeUInt32LE(crc32(data), 0)
  tail.writeUInt32LE(data.length, 4)
  return Buffer.concat([Buffer.from([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]), block, data, tail])
}

const TARBALLS = new Map(
  Object.values(LOCKS).flat().filter((key, i, all) => all.indexOf(key) === i).map((key) => {
    const { name, version } = split(key)
    const manifest = { name, version, main: "index.js", ...(PUBLISH_CONFIG[key] ? { publishConfig: PUBLISH_CONFIG[key] } : {}) }
    return [key, gzipStored(tar([["package/package.json", Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`)], ["package/index.js", Buffer.from(`module.exports = "${key}"\n`)]]))]
  }),
)
const digest = (algorithm, bytes, encoding = "hex") => createHash(algorithm).update(bytes).digest(encoding)
const integrity = (key) => `sha512-${digest("sha512", TARBALLS.get(key), "base64")}`
const tarballPath = (key) => {
  const { name, version } = split(key)
  return `/${name}/-/${name.slice(name.lastIndexOf("/") + 1)}-${version}.tgz`
}

const lockfile = (keys) => `lockfileVersion: '9.0'\npackages:\n${keys.map((k) => `  '${k}':\n    resolution: {integrity: '${integrity(k)}'}\n`).join("")}`
const EMPTY_SCAN = JSON.stringify({ SchemaVersion: 2, Results: [] })

export function seed(root) {
  const write = (path, content) => {
    const file = join(root, "projects", PROJECT, path)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, typeof content === "string" ? content : JSON.stringify(content, null, 2))
  }
  const manifest = JSON.stringify({ name: PROJECT, dependencies: Object.fromEntries(DEPENDENCIES.map((d) => [d.name, d.current])) }, null, 2)
  write("package.json", manifest)
  write("project.json", { id: PROJECT, name: PROJECT, target: TARGET, createdAt: CREATED, manifestSha256: digest("sha256", manifest) })
  const candidate = (version) => ({ version, vector: ZERO, cves: [], signals: [], key: true, resolved: true, published: PUBLISHED })
  const result = (after) => ({
    target: TARGET,
    before: ZERO,
    after,
    dependencies: DEPENDENCIES.map((d) => ({ name: d.name, current: d.current, best: d.best, vector: ZERO, cves: [], candidates: [candidate(d.best)] })),
    warnings: [],
    families: [],
    signalsChecked: CHECKED,
  })
  const analysis = (path, content) => write(`analyses/${ANALYSIS}/${path}`, content)
  analysis("status.json", { state: "done", pnpmVersion: "10.34.5", trivyVersion: "0.76.2", trivyDbDate: DATABASE })
  analysis("candidates.json", JSON.stringify(result(null), null, 2))
  analysis("ranking.json", JSON.stringify(result(ZERO), null, 2))
  analysis("candidates.trivy.json", EMPTY_SCAN)
  analysis("project.trivy.json", EMPTY_SCAN)
  for (const [key, keys] of Object.entries(LOCKS)) analysis(`candidates/${key}/pnpm-lock.yaml`, lockfile(keys))
}

// What the server asked the stand-in for this set: tarball paths and the packages OSV was asked about.
const served = []
const askedOSV = []
const BY_PATH = new Map([...TARBALLS.keys()].map((key) => [tarballPath(key), key]))

// The npm registry's tarballs of this set, and OSV's querybatch answered with no entry when every query names one
// of them. Anything else falls through to the stand-in's 404.
function answer(method, path, body) {
  if (method === "GET" && BY_PATH.has(path)) {
    served.push(path)
    return { type: "application/octet-stream", body: TARBALLS.get(BY_PATH.get(path)) }
  }
  if (method !== "POST" || path !== "/v1/querybatch") return undefined
  const queries = JSON.parse(body.toString()).queries ?? []
  const keys = queries.map((q) => `${q.package?.name}@${q.version}`)
  if (queries.length === 0 || keys.some((key) => !TARBALLS.has(key)) || queries.some((q) => q.package?.ecosystem !== "npm")) return undefined
  askedOSV.push(...keys)
  return { type: "application/json", body: JSON.stringify({ results: queries.map(() => ({})) }) }
}
export const serves = [answer]

// The entries of a .tar.gz: name, type flag and bytes.
function entries(tarGz) {
  const bytes = gunzipSync(tarGz)
  const found = []
  for (let at = 0; at + 512 <= bytes.length; ) {
    const h = bytes.subarray(at, at + 512)
    if (h.every((b) => b === 0)) break
    const field = (from, length) => h.subarray(from, from + length).toString("latin1").replace(/\0[\s\S]*$/, "")
    const size = parseInt(field(124, 12).trim() || "0", 8)
    const prefix = field(345, 155)
    found.push({ name: `${prefix ? `${prefix}/` : ""}${field(0, 100)}`, type: field(156, 1), body: bytes.subarray(at + 512, at + 512 + size) })
    at += 512 + Math.ceil(size / 512) * 512
  }
  return found
}

const fail = (message) => {
  throw new Error(message)
}
const same = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) fail(`${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`)
}

async function drive({ page, baseURL }) {
  await page.goto(new URL(`/projects/${PROJECT}`, baseURL).href)
  await page.getByRole("link", { name: new RegExp(`^Open ${PROJECT} · `) }).click()

  // Review: both updates proposed, no reason asked, Seal open.
  await page.getByRole("heading", { level: 1, name: "Ready to seal", exact: true }).waitFor({ timeout: 15_000 })
  await page.getByText("2 direct dependencies", { exact: true }).waitFor()
  await page.getByRole("button", { name: /^2 packages updated/ }).click()
  for (const d of DEPENDENCIES) await page.getByRole("row").filter({ hasText: d.name }).filter({ hasText: d.current }).filter({ hasText: d.best }).waitFor()
  const seal = page.getByRole("button", { name: "Seal", exact: true })
  same("Seal's aria-disabled", await seal.getAttribute("aria-disabled"), null)
  await seal.click()

  // Seal: the server's export runs, downloading from the stand-in, until the page reads Sealed or stops.
  const end = page.getByRole("heading", { level: 1, name: /^(Sealed|Sealing stopped)$/ })
  await end.waitFor({ timeout: 60_000 })
  if ((await end.textContent()) !== "Sealed") fail(`the export stopped: ${await page.locator("body").innerText()}`)

  const carry = page.getByRole("region", { name: /^To carry/ })
  same("the files to carry", await carry.getByRole("link").evaluateAll((links) => links.map((a) => a.getAttribute("aria-label"))), CARRY.map((name) => `Download ${name}`))
  const files = {}
  for (const name of CARRY) {
    const [download] = await Promise.all([page.waitForEvent("download"), carry.getByRole("link", { name: `Download ${name}`, exact: true }).click()])
    same(`${name}'s download name`, download.suggestedFilename(), name)
    files[name] = readFileSync(await download.path())
  }
  await page.getByRole("link", { name: "Done", exact: true }).waitFor()

  // The signature, against the key the instance publishes.
  const key = await (await page.request.get(new URL("/api/signing-key", baseURL).href)).json()
  const publicKey = createPublicKey(key.publicKeyPem)
  same("the published key's sha256", digest("sha256", publicKey.export({ type: "spki", format: "der" })), key.publicKeySha256)
  const signature = JSON.parse(files["manifest.json.sig"].toString())
  same("the signature's algorithm and key", [signature.algorithm, signature.publicKeySha256], ["ed25519", key.publicKeySha256])
  if (!verify(null, files["manifest.json"], publicKey, Buffer.from(signature.signature, "base64"))) fail("manifest.json.sig does not verify against the instance's key")

  // The manifest lists the set and nothing else; the archive is the one it names and holds exactly its files.
  const manifest = JSON.parse(files["manifest.json"].toString())
  same("the archive's sha256 and size", [manifest.archive.sha256, manifest.archive.size], [digest("sha256", files["packages_npm.tar.gz"]), files["packages_npm.tar.gz"].length])
  same("the manifest's packages", manifest.packages.map((p) => [`${p.name}@${p.version}`, p.file, p.originalIntegrity, p.publishConfigStripped]), SHIPS.map((s) => [s.key, s.file, integrity(s.key), s.stripped]))
  const archived = entries(files["packages_npm.tar.gz"])
  same("the archive's entries", archived.map((e) => [e.name, e.type]), [["out/", "5"], ...SHIPS.map((s) => [`out/${s.file}`, "0"])])
  for (const s of SHIPS) {
    const entry = archived.find((e) => e.name === `out/${s.file}`)
    const listed = manifest.packages.find((p) => p.file === s.file)
    same(`${s.file}'s sha512`, digest("sha512", entry.body), listed.shippedSha512)
    if (!s.stripped) same(`${s.file}'s bytes`, digest("sha512", entry.body), digest("sha512", TARBALLS.get(s.key)))
    const packageJson = JSON.parse(entries(entry.body).find((e) => e.name === "package/package.json").body.toString())
    same(`${s.file}'s package.json name, version and publishConfig`, [packageJson.name, packageJson.version, packageJson.publishConfig], [...Object.values(split(s.key)), undefined])
  }

  // The bytes came from the registry, once per shipped package, and OSV was asked about each.
  same("the tarballs the registry served", [...served].sort(), SHIPS.map((s) => tarballPath(s.key)).sort())
  same("the packages OSV was asked about", [...askedOSV].sort(), SHIPS.map((s) => s.key).sort())
}

export const flows = [{ name: "an npm export driven through the screens ships the set, signed with the instance's key", timeout: 120_000, run: drive }]
