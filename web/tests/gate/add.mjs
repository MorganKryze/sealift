// The Check step of an add, with no project and to a project. Lookups never reach a registry: `POST /api/lookups`
// is answered here in the contract's shape, by the name, version and project each request names, and held for
// the looking-up state. The seeded volume holds one npm project, so `GET /api/projects` and
// `GET /api/projects/<id>` answer here with the projects as the store keeps them: each latest analysis with the
// result its ranking.json or pip-result.json holds. Nothing is written: Check keeps its rows in the page until
// Analyse.

const DATABASE = "2026-12-01T06:12:00Z"
const LONG_NAME = "@acme-billing/ledger-reconciliation-otel-exporter"
const LONG_VERSION = "2024.10.0-rc.1+build.77"
if (LONG_NAME.length !== 49 || LONG_VERSION.length !== 23) throw new Error("the worst case's name and version lost their length")

const named = (name) => ({ state: "named", name })
const stated = (expression) => ({ state: "stated", expression })
const cve = (id, severity, fixedIn = "", fixPublished) => ({ id, severity, fixedIn, ...(fixPublished === undefined ? {} : { fixPublished }) })
const tree = (cves = []) => ({ total: 1, hidden: [], cves, cveDatabase: DATABASE, peers: [], missing: [] })

// What the registry says of each name, at the version the instance takes; `majors` newest first.
const NPM = {
  zod: { version: "4.1.12", published: "2026-10-14T09:00:00Z", majors: ["4.1.12", "3.25.76"], publisher: named("colinhacks"), licence: stated("MIT") },
  "react-hook-form": { version: "7.66.0", published: "2026-11-06T09:00:00Z", publisher: named("bluebill1049"), licence: stated("MIT") },
  "date-fns": { version: "4.1.0", published: "2024-09-17T09:00:00Z", majors: ["4.1.0", "3.6.0"], publisher: named("kossnocorp"), licence: stated("MIT") },
  "@tanstack/react-query": { version: "5.90.5", published: "2026-10-21T09:00:00Z", publisher: named("tannerlinsley"), licence: stated("MIT") },
  "@typescript-eslint/eslint-plugin": { version: "8.46.1", published: "2026-10-13T09:00:00Z", publisher: named("jameshenry"), licence: stated("MIT") },
  "@babel/plugin-transform-async-generator-functions": { version: "7.28.0", published: "2026-07-02T09:00:00Z", publisher: named("nicolo-ribaudo"), licence: stated("MIT") },
  axios: { version: "1.12.2", published: "2026-09-14T09:00:00Z", publisher: named("jasonsaayman"), licence: stated("MIT") },
  "html-minifier": {
    version: "4.0.0",
    published: "2019-04-01T09:00:00Z",
    majors: ["4.0.0", "3.5.21"],
    publisher: named("alexlamsl"),
    licence: stated("MIT"),
    cves: [cve("CVE-2022-37620", "HIGH")],
  },
  request: { version: "2.88.2", published: "2020-02-11T09:00:00Z", publisher: named("mikeal"), licence: stated("Apache-2.0"), cves: [cve("CVE-2023-28155", "MEDIUM")] },
  "node-forge": { version: "1.3.2", published: "2026-09-25T09:00:00Z", publisher: named("dlongley"), licence: stated("(BSD-3-Clause OR GPL-2.0)") },
  vite: { version: "7.1.12", published: "2026-11-03T09:00:00Z", majors: ["7.1.12", "6.4.1"], publisher: named("vitebot"), licence: stated("MIT") },
  ws: { version: "8.18.3", published: "2026-06-28T09:00:00Z", publisher: named("lpinca"), licence: stated("MIT") },
  xlsx: {
    version: "0.18.5",
    published: "2022-03-24T09:00:00Z",
    publisher: named("sheetjs"),
    licence: stated("Apache-2.0"),
    cves: [cve("CVE-2023-30533", "HIGH", "0.19.3", false), cve("CVE-2024-22363", "HIGH", "0.20.2", false)],
  },
  "@tanstack/react-virtual": { version: "3.13.12", published: "2026-10-02T09:00:00Z", publisher: named("tannerlinsley"), licence: stated("MIT") },
  [LONG_NAME]: { version: LONG_VERSION, published: "2026-10-02T09:00:00Z", publisher: named("acme-release-bot"), licence: stated("Apache-2.0") },
}
// The fifty rows' filler: plugins found at their newest version, each with its own date and publisher.
for (let i = 0; i < 37; i++) {
  NPM[`ledger-plugin-${String(i).padStart(2, "0")}`] = {
    version: `${1 + (i % 4)}.${i}.${i % 7}`,
    published: `2026-${String(1 + (i % 11)).padStart(2, "0")}-${String(1 + (i % 27)).padStart(2, "0")}T09:00:00Z`,
    publisher: named(`ledger-maintainer-${i % 5}`),
    licence: stated(i % 3 === 0 ? "MIT OR Apache-2.0" : "MIT"),
  }
}
// A version younger than the instance's minimum release age: too new, with the newest it accepts.
const TOO_NEW = { vite: { version: "7.2.4", published: "2026-11-29T09:00:00Z", accepted: "7.1.12" } }

const PIP = {
  requests: { version: "2.32.5", published: "2025-08-18T09:00:00Z", publisher: named("psf/requests"), licence: stated("Apache-2.0") },
  "plone.namedfile": { version: "7.0.1", published: "2026-10-09T09:00:00Z", publisher: { state: "no-attestation" }, licence: stated("GPL-2.0-only") },
  Charset_Normalizer: { version: "3.4.4", published: "2026-10-13T09:00:00Z", publisher: named("jawah/charset_normalizer"), licence: stated("MIT") },
  "zope.interface": { version: "8.0.1", published: "2026-09-25T09:00:00Z", publisher: { state: "no-attestation" }, licence: stated("ZPL-2.1") },
  numpy: { version: "2.3.4", published: "2026-10-15T09:00:00Z", majors: ["2.3.4", "1.26.4"], publisher: named("numpy/numpy"), licence: stated("BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0") },
  s3fs: { version: "2024.10.0.post1", published: "2024-11-04T09:00:00Z", publisher: { state: "no-attestation" }, licence: stated("BSD-3-Clause") },
  ecdsa: { version: "0.19.1", published: "2026-03-13T09:00:00Z", publisher: { state: "not-available" }, licence: stated("MIT"), cves: [cve("CVE-2024-23342", "HIGH")] },
}

// What an add to web-portal brings: fiber's and drei's newest need react 19, which web-portal holds at 18; the
// releases before them take 18 and ask for three, which web-portal lacks. Each pulls in dependencies the
// project does not hold, drei 22 of them, or 40 in the worst case with the long name and version among them.
const PROJECT_ID = "web-portal"
const HIDDEN_NAMES = ["three-stdlib", "camera-controls", "maath", "meshline", "stats-gl", "three-mesh-bvh", "troika-three-text", "troika-worker-utils", "troika-three-utils", "webgl-sdf-generator", "bidi-js", "require-from-string", "detect-gpu", "glsl-noise", "hls.js", "suspend-react", "tunnel-rat", "utility-types", "@use-gesture/react", "@use-gesture/core", "@mediapipe/tasks-vision", "react-composer"]
const hidden = (via, names, at = "2026-09-01T09:00:00Z") =>
  names.map((name, i) => ({ name, version: name === LONG_NAME ? LONG_VERSION : `${1 + (i % 3)}.${i}.0`, via, published: at, publisher: named(i % 4 === 0 ? "pmndrs" : `maintainer-${i % 5}`), cves: i === 3 ? [cve("CVE-2025-0001", "MEDIUM", "1.4.1")] : [] }))
const REACT = { peer: "react", range: "^19.0.0", projectVersion: "18.3.1", needed: "19.2.0", moves: [{ name: "react", version: "19.2.0" }, { name: "react-dom", version: "19.2.0" }] }
const THREE = (askedBy) => ({ peer: "three", range: ">=0.159", version: "0.180.0", askedBy: [askedBy] })
let worstHidden = false
const R3F = {
  "@react-three/fiber": (version) =>
    version === "8.18.0"
      ? { version, published: "2025-03-20T09:00:00Z", publisher: named("drcmda"), licence: stated("MIT"), tree: { hidden: hidden("@react-three/fiber", HIDDEN_NAMES.slice(0, 10)), missing: [THREE("@react-three/fiber")] } }
      : { version: "9.4.0", published: "2026-10-10T09:00:00Z", publisher: named("drcmda"), licence: stated("MIT"), tree: { peers: [{ ...REACT, dependency: "@react-three/fiber", version: "9.4.0", accepting: "8.18.0" }], missing: [THREE("@react-three/fiber")] } },
  "@react-three/drei": (version) =>
    version === "9.122.0"
      ? {
          version,
          published: "2025-02-13T09:00:00Z",
          publisher: named("drcmda"),
          licence: stated("MIT"),
          tree: { hidden: hidden("@react-three/drei", worstHidden ? [...HIDDEN_NAMES, LONG_NAME, ...Array.from({ length: 17 }, (_, i) => `drei-helper-${String(i).padStart(2, "0")}`)] : HIDDEN_NAMES), missing: [THREE("@react-three/drei")] },
        }
      : { version: "10.7.6", published: "2026-10-28T09:00:00Z", publisher: named("drcmda"), licence: stated("MIT"), tree: { peers: [{ ...REACT, dependency: "@react-three/drei", version: "10.7.6", accepting: "9.122.0" }], missing: [THREE("@react-three/drei")] } },
  three: (version) => ({ version: version ?? "0.180.0", published: "2025-09-03T09:00:00Z", publisher: named("mrdoob"), licence: stated("MIT"), tree: {} }),
}

function lookupOf({ ecosystem, name, version, project }) {
  if (project === PROJECT_ID && R3F[name]) {
    const { tree: more, ...facts } = R3F[name](version)
    const total = 1 + (more.hidden?.length ?? 0)
    return { name, ecosystem, state: "found", accepted: facts.version, majors: [facts.version], ...facts, tree: { ...tree(), total, hidden: [], peers: [], missing: [], ...more } }
  }
  const known = ecosystem === "pip" ? PIP[name] : NPM[name]
  const base = { name, ecosystem, publisher: { state: "not-available" }, licence: { state: "not-available" } }
  if (!known) return { ...base, state: "unknown" }
  const { cves, majors, ...facts } = known
  const young = version ? TOO_NEW[name] : undefined
  if (young && young.version === version) return { ...base, ...facts, ...young, state: "too-new", majors: majors ?? [facts.version], tree: tree(cves) }
  return { ...base, ...facts, state: "found", version: version ?? facts.version, accepted: facts.version, majors: majors ?? [facts.version], tree: tree(cves) }
}

// POST /api/lookups answered from the tables above; with hold, never answered, so every row stays Looking up, or
// only the rows whose names hold lists.
const lookups = (hold = false) => (page) =>
  page.route((url) => url.pathname === "/api/lookups", (route) => {
    if (route.request().method() !== "POST") return route.fallback()
    const body = route.request().postDataJSON()
    if (hold === true || (Array.isArray(hold) && hold.includes(body.name))) return new Promise((done) => page.once("close", done)).then(() => route.abort().catch(() => {}))
    return route.fulfill({ json: lookupOf(body) })
  })

// The projects as the store keeps them, latest crossing first: web-portal and a pip one among invented names, one
// of 40 characters, a crossing a day apart.
const NPM_TARGET = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "10.34.5" }
const PIP_TARGET = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
const FIRST = [
  ["web-portal", "npm", 150],
  ["billing-api", "npm", 85],
  ["data-pipeline", "pip", 48],
  ["customer-onboarding-portal-frontend-next", "npm", 215],
  ["search-indexer", "npm", 416],
  ["admin-console", "npm", 865],
  ["plone-intranet", "pip", 44],
  ["kiosk-ui", "npm", 142],
]
const dependency = (name, current) => ({ name, current, vector: [0, 0, 0, 0, 0], cves: [], candidates: [] })
function stored(i, [id, ecosystem, count]) {
  const createdAt = new Date(Date.UTC(2026, 10, 26, 9) - i * 86_400_000).toISOString().replace(".000", "")
  const analysisId = createdAt.replace(/[-:]/g, "")
  const base = { id: analysisId, projectId: id, state: "done", createdAt, trivyVersion: "0.76.2", trivyDbDate: "2026-11-25T06:12:00Z" }
  if (ecosystem === "pip") {
    const packages = Array.from({ length: count }, (_, n) => ({ name: `pkg-${n}`, version: "1.0.0", cves: [] }))
    return { project: { id, name: id, ecosystem, pipTarget: PIP_TARGET }, analysis: { ...base, uvVersion: "0.13.7", pipResult: { target: PIP_TARGET, files: ["requirements.txt"], packages, blocking: [], warnings: [] } } }
  }
  const dependencies = [dependency("react", "18.3.1"), dependency("react-dom", "18.3.1"), ...Array.from({ length: count - 2 }, (_, n) => dependency(`dep-${n}`, "1.0.0"))]
  return { project: { id, name: id, ecosystem, target: NPM_TARGET }, analysis: { ...base, pnpmVersion: "10.34.5", result: { target: NPM_TARGET, before: [0, 0, 0, 0, 0], after: [0, 0, 0, 0, 0], dependencies, warnings: [] } } }
}
const catalogue = (n) =>
  Array.from({ length: n }, (_, i) => stored(i, FIRST[i] ?? [`service-${String(i).padStart(3, "0")}`, i % 3 === 0 ? "pip" : "npm", 20 + ((i * 37) % 400)]))
const projects = (n) => async (page) => {
  const all = catalogue(n)
  await page.route((url) => url.pathname === "/api/projects", (route) => route.fulfill({ json: all.map(({ project, analysis }) => ({ ...project, lastAnalysis: analysis })) }))
  await page.route(
    (url) => url.pathname.startsWith("/api/projects/") && all.some(({ project }) => url.pathname === `/api/projects/${project.id}`),
    (route) => {
      const { project, analysis } = all.find(({ project }) => route.request().url().endsWith(`/api/projects/${project.id}`))
      return route.fulfill({ json: { ...project, analyses: [analysis], exports: [] } })
    },
  )
}
const both = (...steps) => async (page) => {
  for (const step of steps) await step(page)
}
const worst = (on) => async () => {
  worstHidden = on
}

// Types the names into the field and presses Enter, as a user does, once the page has drawn it.
const typed = (names, ecosystem = "npm") => async (page) => {
  if (ecosystem === "pip") await page.getByRole("button", { name: "pip", exact: true }).click()
  const field = page.getByRole("textbox", { name: "Package names" })
  await field.fill(names.join(" "))
  await field.press("Enter")
}

const USUAL = ["zod", "react-hook-form", "date-fns"]
const WITH_CVES = ["axios", "html-minifier", "request"]
const WORST = [
  "zod",
  "react-hook-form",
  "@tanstack/react-query",
  "@typescript-eslint/eslint-plugin",
  "@babel/plugin-transform-async-generator-functions",
  "axios",
  "html-minifier",
  "request",
  "node-forge",
  "vite@7.2.4",
  "ws",
  "zod-openapi-generatorr",
]
// Fifty rows: the twelve, the 49-character scoped name at its 23-character version, and 37 plugins.
const FIFTY = [...WORST, `${LONG_NAME}@${LONG_VERSION}`, ...Array.from({ length: 37 }, (_, i) => `ledger-plugin-${String(i).padStart(2, "0")}`)]
const PIP_NAMES = ["requests", "plone.namedfile", "Charset_Normalizer", "zope.interface", "numpy", "s3fs", "ecdsa"]

const PATH = "/add"
const TO_PROJECT = `/add?project=${PROJECT_ID}`
const R3F_NAMES = ["@react-three/fiber", "@react-three/drei", "xlsx"]
const button = (name) => ({ role: "button", name })

export const states = [
  { path: PATH, name: "empty with focus", focus: { role: "textbox", name: "Package names" }, ready: "Add a package first" },
  { path: PATH, name: "usual with hover", before: lookups(), act: typed(USUAL), hover: { role: "row", name: /^react-hook-form/ }, ready: "kossnocorp" },
  { path: PATH, name: "version open", before: lookups(), act: typed(USUAL), click: [button("4.1.12")], ready: "newest 3.x" },
  { path: PATH, name: "CVE help open", before: lookups(), act: typed(WITH_CVES), click: [button("What a CVE is")], ready: "jasonsaayman" },
  { path: PATH, name: "looking up", before: lookups(true), act: typed(WORST), ready: "Looking up 12 packages" },
  {
    path: PATH,
    name: "worst case of 12 with focus on Use",
    before: lookups(),
    act: typed(WORST),
    click: [button("1 high CVE on html-minifier")],
    focus: button("Use 7.1.12"),
    ready: "2 packages to fix first",
  },
  { path: PATH, name: "worst case of 50", widths: [390, 640], before: lookups(), act: typed(FIFTY), ready: "2 packages to fix first" },
  { path: PATH, name: "pip with a long licence", before: lookups(), act: typed(PIP_NAMES, "pip"), click: [button("4 more licences of numpy"), button("1 high CVE on ecdsa")], ready: "No attestation" },
  { path: PATH, name: "the list of 40 projects", before: projects(40), click: [button("Add to a project")], ready: "customer-onboarding-portal-frontend-next" },
  { path: PATH, name: "the list of 200 projects", widths: [390, 640, 1024, 1280], before: projects(200), click: [button("Add to a project")], ready: "service-199" },
  { path: TO_PROJECT, name: "to a project, xlsx's CVEs open", before: both(projects(40), lookups(), worst(false)), act: typed(["zod", "xlsx"]), click: [button("2 high CVEs on xlsx")], ready: "0.19.3 not on npm" },
  { path: TO_PROJECT, name: "to a project, the CVE term open", before: both(projects(40), lookups(), worst(false)), act: typed(["zod", "xlsx"]), click: [button("What a CVE is")], ready: "sheetjs" },
  {
    path: TO_PROJECT,
    name: "to a project, the react conflict and a missing peer",
    before: both(projects(40), lookups(), worst(false)),
    act: typed(R3F_NAMES),
    focus: button("Add three"),
    ready: "1 peer dependency to add first",
  },
  {
    path: TO_PROJECT,
    name: "to a project, three added and drei's 22 open",
    before: both(projects(40), lookups(), worst(false)),
    act: typed([...R3F_NAMES, "three"]),
    click: [button("22 hidden dependencies of @react-three/drei")],
    ready: "react-composer",
  },
  {
    path: TO_PROJECT,
    name: "to a project, 40 hidden under drei",
    widths: [390, 640, 1024, 1280],
    before: both(projects(200), lookups(), worst(true)),
    act: typed([...R3F_NAMES, "three"]),
    click: [button("40 hidden dependencies of @react-three/drei")],
    ready: LONG_VERSION,
  },
  { path: TO_PROJECT, name: "to a project, a long name and version", before: both(projects(40), lookups(), worst(false)), act: typed([`${LONG_NAME}@${LONG_VERSION}`, "zod"]), ready: "acme-release-bot" },
  {
    path: TO_PROJECT,
    name: "to a project, looking up with an unknown name",
    before: both(projects(40), lookups(["@tanstack/react-virtual"]), worst(false)),
    act: typed(["zod", "@tanstack/react-virtual", "react-three-fiber"]),
    ready: "No package with this name on npm",
  },
  { path: "/add?project=data-pipeline", name: "to a pip project", before: both(projects(40), lookups()), act: typed(PIP_NAMES.slice(0, 4)), ready: "No attestation" },
  { path: "/instance", name: "the four review rules", ready: "Peer conflict" },
]
