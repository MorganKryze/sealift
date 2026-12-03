// A dependency the registry or the index does not hold, on the Online screens. `seed` writes each project
// to the collection's data volume before the server starts, as the store writes it: a failed resolve's
// status.json with `missing`, an analysis that left dependencies out with its without.json and `without` in
// ranking.json or pip-result.json, and a pip result whose blocking pin is `missing`. The server answers every
// route, review-check included; a reason sits in sessionStorage, as the Review keeps it.

import { createHash } from "node:crypto"
import { mkdirSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"

const NPM = "registry.npmjs.org"
const PYPI = "pypi.org"
const CREATED = "2026-12-02T09:00:00Z"
const DATABASE = "2026-12-02T06:12:00Z"
const ANALYSIS = "20261202T091500Z"
const NPM_TARGET = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "10.34.5" }
const PIP_TARGET = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
const ZERO = [0, 0, 0, 0, 0]

// The worst case: a 214-byte scoped name, a 64-byte version and a 253-byte host with its port.
const fill = (start, length, word) => {
  let text = start
  while (text.length < length) text += word
  return `${text.slice(0, length - 1)}x`
}
const LONG_NAME = fill("@northwind-platform-engineering/", 214, "design-system-tokens-")
const LONG_VERSION = fill("1.0.0-beta.12+build.", 64, "20251101a")
const LONG_HOST = `${[fill("", 63, "npm-registry-mirror-"), fill("", 63, "platform-engineering-"), fill("", 63, "northwind-internal-"), fill("", 61, "example-")].join(".")}:4873`
const LONG_REASON = `${"The kiosk team carries this package apart on the vendor's signed key at the next crossing, and the build waits for it. ".repeat(3).slice(0, 299)}.`

// pnpm's words, captured on pnpm 10.34.5 against registry.npmjs.org, with the package names changed, as the
// resolve step records them.
const NO_VERSION = (name, version) =>
  `resolve project: pnpm install:  ERR_PNPM_NO_MATCHING_VERSION  No matching version found for ${name}@${version} while fetching it from https://registry.npmjs.org/: exit status 1`
const FETCH_404 = "resolve project: pnpm install:  ERR_PNPM_FETCH_404  GET https://registry.npmjs.org/ghost-pad: Not Found - 404: exit status 1"
// uv's words, captured with uv 0.13.10 against a local simple index, as the resolve step records them.
const UV_NO_VERSION =
  "resolve: uv pip compile: error: No solution found when resolving dependencies\n  cause: Because there is no version of beta==2.0.0 and all versions of gamma depend on beta==2.0.0, we can conclude that all versions of gamma cannot be used."

const numbered = (count, prefix) => Array.from({ length: count }, (_, i) => [`${prefix}-${String(i).padStart(3, "0")}`, `${1 + (i % 9)}.${i % 23}.${i % 7}`])
const dep = (name, version, registry = NPM, more = {}) => ({ name, version, registry, direct: true, ...more })
const missingOf = (dependencies, direct, offered) => ({ dependencies, count: dependencies.length, direct, offered })
const sha = (text) => createHash("sha256").update(text).digest("hex")

function writer(root, project) {
  return (path, content) => {
    const file = join(root, "projects", project, path)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, typeof content === "string" ? content : JSON.stringify(content, null, 2))
  }
}

// An npm project whose package.json pins every pair, and its analysis directory's writer.
function npmProject(root, id, pins) {
  const write = writer(root, id)
  const manifest = JSON.stringify({ name: id, dependencies: Object.fromEntries(pins) }, null, 2)
  write("package.json", manifest)
  write("project.json", { id, name: id, target: NPM_TARGET, createdAt: CREATED, manifestSha256: sha(manifest) })
  return (path, content) => write(`analyses/${ANALYSIS}/${path}`, content)
}

// A pip project whose requirements.txt pins every pair, and its analysis directory's writer.
function pipProject(root, id, pins) {
  const write = writer(root, id)
  write("requirements/requirements.txt", `${pins.map(([name, version]) => `${name}==${version}`).join("\n")}\n`)
  write("project.json", { id, name: id, createdAt: CREATED, ecosystem: "pip", pipTarget: PIP_TARGET, requirements: ["requirements.txt"] })
  return (path, content) => write(`analyses/${ANALYSIS}/${path}`, content)
}

const steps = (failed, error) => [
  { name: "validate", state: "done" },
  { name: "prepare-tools", state: "done" },
  { name: failed, state: "failed", error },
]

// A resolve that failed with `missing` recorded, as an npm analysis leaves it.
function npmStopped(root, id, { missing, error, others = 14 }) {
  const pins = [...missing.dependencies.filter((d) => d.direct).map((d) => [d.name, d.version]), ...numbered(others, `${id}-lib`)]
  const analysis = npmProject(root, id, pins)
  analysis("status.json", { state: "failed", pnpmVersion: "10.34.5", trivyVersion: "0.76.2", trivyDbDate: DATABASE, steps: steps("resolve-project", error), missing })
  analysis("log.txt", `${error.replace("resolve project: pnpm install: ", "pnpm: ")}\n`)
}

// An npm update that left `without` out: lodash moves to its fix, express stays.
function npmWithout(root, id, without) {
  const analysis = npmProject(root, id, [["express", "4.21.2"], ["lodash", "4.17.20"], ...without.map((d) => [d.name, d.version]), ...numbered(24, `${id}-lib`)])
  const lodash = [{ id: "CVE-2021-23337", severity: "HIGH", package: "lodash@4.17.20", fixedIn: "4.17.21" }]
  const candidate = (version) => ({ version, vector: ZERO, cves: [], signals: [], key: true, resolved: true, published: "2025-03-31T14:00:00Z" })
  const result = (after) => ({
    target: NPM_TARGET,
    before: [0, 1, 0, 0, 0],
    after,
    dependencies: [
      { name: "express", current: "4.21.2", vector: ZERO, cves: [], candidates: [] },
      { name: "lodash", current: "4.17.20", best: "4.17.21", vector: [0, 1, 0, 0, 0], cves: lodash, candidates: [candidate("4.17.21")] },
      ...numbered(24, `${id}-lib`).map(([name, version]) => ({ name, current: version, vector: ZERO, cves: [], candidates: [] })),
    ],
    warnings: [],
    without,
  })
  analysis("status.json", { state: "done", pnpmVersion: "10.34.5", trivyVersion: "0.76.2", trivyDbDate: DATABASE })
  analysis("without.json", without)
  analysis("candidates.json", JSON.stringify(result(null), null, 2))
  analysis("ranking.json", JSON.stringify(result(ZERO), null, 2))
}

const wheel = (name, version, i) => ({
  file: `${name.replace(/-/g, "_")}-${version}-py3-none-any.whl`,
  url: `https://files.pythonhosted.org/packages/${String(i).padStart(2, "0")}/${name}-${version}.whl`,
  sha256: (i + 1).toString(16).padStart(64, "0"),
  size: 112_000,
  uploadedAt: "2025-03-31T14:00:00Z",
})
const pipPins = numbered(12, "ledger-lib")
const pipPackages = (pins) =>
  pins.map(([name, version], i) => ({ name, version, files: ["requirements.txt"], pinnedAt: [{ file: "requirements.txt", line: i + 1 }], wheel: wheel(name, version, i), cves: [] }))

// A pip analysis that went on to Review with redis 9.9.9, which pypi.org names in no file.
function pipNotOnIndex(root, id) {
  const pins = [...pipPins, ["redis", "9.9.9"]]
  const analysis = pipProject(root, id, pins)
  const place = [{ file: "requirements.txt", line: pins.length }]
  const packages = [...pipPackages(pipPins), { name: "redis", version: "9.9.9", files: ["requirements.txt"], pinnedAt: place, cves: [] }]
  analysis("status.json", { state: "done", uvVersion: "0.13.7", trivyVersion: "0.76.2", trivyDbDate: DATABASE })
  analysis("pip-result.json", {
    target: PIP_TARGET,
    files: ["requirements.txt"],
    packages: packages.sort((a, b) => a.name.localeCompare(b.name)),
    blocking: [{ name: "redis", version: "9.9.9", kind: "missing", detail: `not on ${PYPI}, which names no file of this version`, pinnedAt: place, registry: PYPI }],
    warnings: [],
    missing: missingOf([dep("redis", "9.9.9", PYPI)], pins.length, true),
  })
}

// A pip update that left redis out.
function pipWithout(root, id) {
  const without = [dep("redis", "9.9.9", PYPI)]
  const analysis = pipProject(root, id, [...pipPins, ["redis", "9.9.9"]])
  analysis("status.json", { state: "done", uvVersion: "0.13.7", trivyVersion: "0.76.2", trivyDbDate: DATABASE })
  analysis("without.json", without)
  analysis("pip-result.json", { target: PIP_TARGET, files: ["requirements.txt"], packages: pipPackages(pipPins), blocking: [], warnings: [], without })
}

// A pip resolve that stopped on beta, which gamma asks for and the index does not hold.
function pipStopped(root, id) {
  const analysis = pipProject(root, id, [["gamma", "1.0.0"], ["alpha", "2.4.1"]])
  const missing = missingOf([dep("beta", "2.0.0", PYPI, { direct: false })], 2, false)
  analysis("status.json", { state: "failed", uvVersion: "0.13.7", trivyVersion: "0.76.2", trivyDbDate: DATABASE, steps: steps("resolve", UV_NO_VERSION), missing })
  analysis("log.txt", `uv: ${UV_NO_VERSION.replace("resolve: uv pip compile: ", "")}\n`)
}

const TEN = [dep(LONG_NAME, LONG_VERSION, LONG_HOST), ...numbered(8, "@northwind/kiosk-widget").map(([name]) => dep(name, LONG_VERSION, LONG_HOST)), dep("xlsx", "0.20.3", LONG_HOST)]

export function seed(root) {
  npmStopped(root, "absent-one", { missing: missingOf([dep("xlsx", "0.20.3")], 15, true), error: NO_VERSION("xlsx", "0.20.3") })
  npmStopped(root, "absent-three", {
    missing: missingOf([dep("ghost-pad", "1.0.0", NPM, { unknown: true }), dep("left-padd", "1.3.0", NPM, { unknown: true }), dep("xlsx", "0.20.3")], 17, true),
    error: FETCH_404,
  })
  npmStopped(root, "absent-transitive", {
    missing: missingOf([dep("left-pad", "^9.0.0", NPM, { direct: false, askedBy: "pad-all@1.0.0" })], 14, false),
    error: NO_VERSION("left-pad", "^9.0.0"),
  })
  npmStopped(root, "absent-many", {
    missing: missingOf(numbered(12, "pkg").map(([name]) => dep(name, "1.0.0")), 20, false),
    error: NO_VERSION("pkg-000", "1.0.0"),
    others: 8,
  })
  npmStopped(root, "absent-worst", { missing: missingOf(TEN, 24, true), error: NO_VERSION("xlsx", "0.20.3") })
  pipNotOnIndex(root, "absent-pip-index")
  pipStopped(root, "absent-pip-transitive")
  npmWithout(root, "absent-band", [dep("xlsx", "0.20.3")])
  npmWithout(root, "absent-band-worst", TEN)
  pipWithout(root, "absent-pip-band")
}

const button = (name) => ({ role: "button", name })
// A reason recorded for each named dependency, as the Review keeps it in sessionStorage.
const reasoned = (names, text) => (page) =>
  page.addInitScript(([key, value]) => sessionStorage.setItem(key, JSON.stringify(value)), [`sealift:reasons:${ANALYSIS}`, Object.fromEntries(names.map((name) => [`missing:${name}`, text]))])
const WORST = [390, 640, 1024, 1280]
const NPM_FACT = "xlsx 0.20.3 is not on registry.npmjs.org. The archive does not carry it."
const PIP_FACT = "redis 9.9.9 is not on pypi.org. The archive does not carry it."

export const states = [
  { path: "/crossings/absent-one", name: "stopped on one dependency", ready: "A dependency is not on registry.npmjs.org" },
  { path: "/crossings/absent-three", name: "stopped on three dependencies", ready: "3 dependencies are not on registry.npmjs.org" },
  { path: "/crossings/absent-transitive", name: "stopped on a dependency of a dependency", ready: "A dependency is not on registry.npmjs.org" },
  { path: "/crossings/absent-many", name: "stopped on too many", ready: "12 of 20 dependencies are not on registry.npmjs.org" },
  { path: "/crossings/absent-worst", name: "stopped, the worst case", widths: WORST, ready: `10 dependencies are not on ${LONG_HOST}` },
  { path: "/crossings/absent-pip-index", name: "a pin not on the index", ready: "Not on pypi.org" },
  { path: "/crossings/absent-pip-transitive", name: "stopped on a dependency of a dependency", ready: "A dependency is not on pypi.org" },
  { path: "/crossings/absent-band", name: "a reason missing", ready: "Opens once xlsx has a reason." },
  { path: "/crossings/absent-band", name: "Decide open", click: [button("Decide xlsx")], ready: NPM_FACT },
  { path: "/crossings/absent-band", name: "ready to seal", before: reasoned(["xlsx"], "Carried on the vendor's key."), ready: "Ready to seal" },
  {
    path: "/crossings/absent-band-worst",
    name: "the worst case",
    widths: WORST,
    before: reasoned(TEN.filter((d) => d.name !== "xlsx").map((d) => d.name), LONG_REASON),
    ready: "Opens once xlsx has a reason.",
  },
  { path: "/crossings/absent-pip-band", name: "a reason missing", ready: "Opens once redis has a reason." },
  { path: "/crossings/absent-pip-band", name: "Decide open", click: [button("Decide redis")], ready: PIP_FACT },
  { path: "/crossings/absent-pip-band", name: "ready to seal", before: reasoned(["redis"], "The vendor ships it on its own key."), ready: "Ready to seal" },
]
