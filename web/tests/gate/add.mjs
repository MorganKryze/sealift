// The Check step of an add with no project. Lookups never reach a registry: `POST /api/lookups` is answered
// here in the contract's shape, by the name and version each request names, and held for the looking-up
// state. Nothing is written to the store: Check keeps its rows in the page until Analyse.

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

function lookupOf({ ecosystem, name, version }) {
  const known = ecosystem === "pip" ? PIP[name] : NPM[name]
  const base = { name, ecosystem, publisher: { state: "not-available" }, licence: { state: "not-available" } }
  if (!known) return { ...base, state: "unknown" }
  const { cves, majors, ...facts } = known
  const young = version ? TOO_NEW[name] : undefined
  if (young && young.version === version) return { ...base, ...facts, ...young, state: "too-new", majors: majors ?? [facts.version], tree: tree(cves) }
  return { ...base, ...facts, state: "found", version: version ?? facts.version, accepted: facts.version, majors: majors ?? [facts.version], tree: tree(cves) }
}

// POST /api/lookups answered from the tables above; with hold, never answered, so every row stays Looking up.
const lookups = (hold = false) => (page) =>
  page.route((url) => url.pathname === "/api/lookups", (route) => {
    if (route.request().method() !== "POST") return route.fallback()
    if (hold) return new Promise((done) => page.once("close", done)).then(() => route.abort().catch(() => {}))
    return route.fulfill({ json: lookupOf(route.request().postDataJSON()) })
  })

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
]
