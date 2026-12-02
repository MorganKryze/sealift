// The Review step of an add, and an add's failed Analyse. Each project and its analysis are answered by
// page.route in the shape the store keeps them: an add's `add` from add.json, its result from ranking.json
// with `add`, or pip-result.json with `add` for pip.

const ID = "kiosk-ui"
const ANALYSIS = "20261130T104200Z"
const PATH = `/crossings/${ID}?analysis=${ANALYSIS}`
const CREATED = "2026-11-30T10:42:00Z"
const DATABASE = "2026-11-30T06:00:00Z"
const NPM_TARGET = { os: "linux", cpu: "x64", libc: "glibc", node: "22.17.1", pnpmVer: "10.34.5" }
const PIP_TARGET = { python: "3.11.2", os: "linux", cpu: "x86_64", glibc: "2.28", uvVer: "0.13.7" }
const LONG_NAME = "@babel/plugin-transform-async-generator-functions"
const LONG_VERSION = "1.0.0-beta.12+build.345"

const cve = (id, severity, pkg, fixedIn = "") => ({ id, severity, package: pkg, fixedIn })
const named = (name) => ({ state: "named", name })
const pkg = (name, version, { via, cves = [], publisher = "diegomura", published = "2026-07-20T09:00:00Z" } = {}) => ({
  name,
  version,
  ...(via ? { via } : {}),
  published,
  publisher: named(publisher),
  cves,
})
const pin = (name, version, cves = []) => ({
  name,
  current: "",
  vector: [0, 0, 0, 0, 0],
  cves: [],
  candidates: [{ version, vector: [0, 0, 0, 0, 0], cves, signals: [], key: true, resolved: true, published: "2022-03-24T10:00:00Z", leavesLine: false }],
})

const XLSX_CVES = [cve("CVE-2023-30533", "HIGH", "xlsx@0.18.5"), cve("CVE-2024-22363", "HIGH", "xlsx@0.18.5")]
const QUILL_CVE = cve("GHSA-4943-9vgg-gr5r", "MEDIUM", "quill@1.3.7")
const ADVISORIES = {
  "CVE-2023-30533": { title: "Prototype pollution when a crafted file is read", published: "2023-04-24T00:00:00Z" },
  "CVE-2024-22363": { title: "Regular expression denial of service in the parser", published: "2024-04-05T00:00:00Z" },
}

// web-portal adds xlsx and date-fns: xlsx carries two CVEs no version fixes.
const XLSX_ADD = {
  before: [0, 1, 1, 0, 0],
  after: [0, 3, 1, 0, 0],
  dependencies: [pin("xlsx", "0.18.5", XLSX_CVES), pin("date-fns", "4.1.0")],
  add: {
    unchanged: 150,
    peers: [],
    packages: [
      pkg("xlsx", "0.18.5", { cves: XLSX_CVES, publisher: "sheetjs", published: "2022-03-24T10:00:00Z" }),
      pkg("date-fns", "4.1.0", { publisher: "kossnocorp", published: "2024-09-17T09:00:00Z" }),
      ...["clone", "deep-equal", "extend", "fast-diff", "parchment", "eventemitter3", "quill-delta", "frac"].map((name) => pkg(name, "2.1.2", { via: "xlsx", publisher: "sheetjs" })),
    ],
  },
}

// kiosk-ui adds four packages: react-quill asks for react 16 to 18 where the project has 19, quill under it
// carries a CVE with no fix, and 40 hidden dependencies sit under three of them.
const hiddenUnder = (via, names, version = "3.1.2") => names.map((name) => pkg(name, version, { via }))
const WORST = {
  before: [2, 38, 117, 9, 0],
  after: [2, 38, 118, 9, 0],
  dependencies: [pin("react-quill", "2.0.0", [QUILL_CVE]), pin("@react-pdf/renderer", "4.3.0"), pin("papaparse", "5.5.3"), pin(LONG_NAME, "7.28.0")],
  add: {
    unchanged: 1240,
    peers: [{ dependency: "react-quill", version: "2.0.0", peer: "react", range: "^16 || ^17 || ^18", projectVersion: "19.2.0" }],
    packages: [
      pkg("react-quill", "2.0.0", { publisher: "alexkrolick", published: "2022-08-02T09:00:00Z" }),
      pkg("@react-pdf/renderer", "4.3.0"),
      pkg("papaparse", "5.5.3", { publisher: "pokoli" }),
      pkg(LONG_NAME, "7.28.0", { publisher: "nicolo-ribaudo" }),
      pkg("quill", "1.3.7", { via: "react-quill", cves: [QUILL_CVE], publisher: "jhchen" }),
      ...hiddenUnder("react-quill", ["@types/quill", "clone", "deep-equal", "eventemitter3", "extend", "fast-diff", "parchment", "quill-delta"]),
      pkg("@babel/helper-plugin-utils", "7.27.1", { via: LONG_NAME, publisher: "nicolo-ribaudo" }),
      pkg("@babel/helper-remap-async-to-generator", LONG_VERSION, { via: LONG_NAME, publisher: "nicolo-ribaudo" }),
      pkg("@babel/traverse", "7.28.4", { via: LONG_NAME, publisher: "nicolo-ribaudo" }),
      ...hiddenUnder("@react-pdf/renderer", Array.from({ length: 28 }, (_, i) => `@react-pdf/part-${String(i).padStart(2, "0")}`)),
    ],
  },
}

const PIP_ADD = {
  add: {
    unchanged: 0,
    peers: [],
    packages: [
      pkg("httpx", "0.28.1", { publisher: "encode/httpx", published: "2024-12-06T09:00:00Z" }),
      ...hiddenUnder("httpx", ["anyio", "certifi", "h11", "httpcore", "idna", "sniffio"], "1.0.0"),
    ],
  },
}

const projectOf = ({ ecosystem = "npm", name = ID, analysis }) => ({
  id: ID,
  name,
  ecosystem,
  createdAt: "2026-11-01T09:00:00Z",
  target: NPM_TARGET,
  analyses: [analysis],
  exports: [],
})
const doneAdd = (result, alone = false) => ({
  id: ANALYSIS,
  projectId: ID,
  state: "done",
  createdAt: CREATED,
  trivyVersion: "0.76.2",
  trivyDbDate: DATABASE,
  pnpmVersion: "10.34.5",
  add: { alone, packages: result.add.packages.filter((p) => !p.via).map(({ name, version }) => ({ name, version })) },
  result: { target: NPM_TARGET, warnings: [], advisories: ADVISORIES, ...result },
})

const answer = (project) => (page) =>
  page.route((url) => url.pathname === `/api/projects/${ID}`, (route) => (route.request().method() === "GET" ? route.fulfill({ json: project }) : route.fallback()))
// The review-check route as the export answers it: the needs and refusals given, each need covered once a
// reason names it, and the packages the request keeps signed under the via the add records.
const check = (add, { needs = [], refusals = [] } = {}) => (page) =>
  page.route((url) => url.pathname === `/api/projects/${ID}/analyses/${ANALYSIS}/review-check`, (route) => {
    const req = route.request().postDataJSON()
    const kept = (name) => Object.keys(req.selection ?? {}).length === 0 || name in req.selection
    const given = (n) => (req.reasons ?? []).some((r) => r.kind === n.kind && r.dependencies.join() === n.dependencies.join())
    const asked = needs.filter((n) => kept(n.dependencies[0])).map((n) => ({ ...n, covered: given(n) }))
    const refused = refusals.filter((r) => kept(r.name)).map((r) => r.words)
    const added = add.packages.filter((p) => kept(p.via ?? p.name)).map(({ name, version, via }) => ({ name, version, ...(via ? { via } : {}) }))
    const peers = add.peers.filter((p) => kept(p.dependency))
    return route.fulfill({ json: { ready: refused.length === 0 && asked.every((n) => n.covered), needs: asked, refusals: refused, reasonProblems: [], signed: { added, moves: [], peers } } })
  })
// The review-check route while the start still prepares Trivy, in the body the export's own check writes.
const preparing = (page) =>
  page.route((url) => url.pathname === `/api/projects/${ID}/analyses/${ANALYSIS}/review-check`, (route) =>
    route.fulfill({
      status: 409,
      contentType: "application/problem+json",
      body: JSON.stringify({ detail: "the start has not prepared every tool yet; missing lists what it waits for", missing: ["trivy"], status: 409, title: "tools not ready", type: "tools-missing" }),
    }),
  )
const XLSX_NEED = { kind: "cve-without-fix", dependencies: ["xlsx"], version: "0.18.5", cves: ["CVE-2023-30533", "CVE-2024-22363"] }
const XLSX_REFUSAL = { name: "xlsx", words: "review.cveWithoutFix is refuse: xlsx 0.18.5 keeps CVE-2023-30533 and CVE-2024-22363, which no version fixes, and cannot cross" }
const WORST_NEEDS = [
  { kind: "peer-mismatch", dependencies: ["react-quill"], version: "2.0.0", peer: "react", peerVersion: "19.2.0" },
  { kind: "cve-without-fix", dependencies: ["react-quill"], version: "2.0.0", cves: ["GHSA-4943-9vgg-gr5r"] },
]

const both = (...steps) => async (page) => {
  for (const step of steps) await step(page)
}

const pipReady = projectOf({
  ecosystem: "pip",
  analysis: {
    id: ANALYSIS,
    projectId: ID,
    state: "done",
    createdAt: CREATED,
    trivyDbDate: DATABASE,
    uvVersion: "0.13.7",
    add: { alone: true, packages: [{ name: "httpx", version: "0.28.1" }] },
    pipResult: { target: PIP_TARGET, files: ["requirements.txt"], packages: [], blocking: [], warnings: [], ...PIP_ADD },
  },
})
const failedAdd = projectOf({
  analysis: {
    id: ANALYSIS,
    projectId: ID,
    state: "failed",
    createdAt: CREATED,
    add: { alone: false, packages: [{ name: "xlsx", version: "0.18.5" }] },
    failure: { step: "resolve-project", message: "resolve project: pnpm install: ERR_PNPM_NO_MATCHING_VERSION No matching version found for xlsx@0.18.5: exit status 1" },
  },
})
const log = (page) => page.route((url) => url.pathname.endsWith(`/analyses/${ANALYSIS}/log`), (route) => route.fulfill({ status: 200, contentType: "text/plain", body: "" }))

const button = (name) => ({ role: "button", name })
const xlsx = both(answer(projectOf({ name: "web-portal", analysis: doneAdd(XLSX_ADD) })), check(XLSX_ADD.add, { needs: [XLSX_NEED] }))
const xlsxRefused = both(answer(projectOf({ name: "web-portal", analysis: doneAdd(XLSX_ADD) })), check(XLSX_ADD.add, { refusals: [XLSX_REFUSAL] }))
const worst = both(answer(projectOf({ analysis: doneAdd(WORST) })), check(WORST.add, { needs: WORST_NEEDS }))

export const states = [
  { path: PATH, name: "an add with a reason missing", before: xlsx, ready: "Opens once xlsx has a reason." },
  { path: PATH, name: "an add with Decide open on xlsx", before: xlsx, click: [button("Decide xlsx")], ready: "sheetjs" },
  { path: PATH, name: "an add refused by the instance", before: xlsxRefused, ready: "Opens once xlsx is out of the add." },
  { path: PATH, name: "an add waiting for the tools", before: both(answer(projectOf({ name: "web-portal", analysis: doneAdd(XLSX_ADD) })), preparing), ready: "Opens once its tools are ready." },
  {
    path: PATH,
    name: "an add with 40 hidden and a peer conflict",
    widths: [390, 640, 1024, 1280],
    before: worst,
    click: [button("40 hidden dependencies")],
    ready: "15 of 40",
  },
  {
    path: PATH,
    name: "an add with 40 hidden, scrolled",
    before: worst,
    act: async (page) => {
      await page.getByRole("button", { name: "40 hidden dependencies", exact: true }).click()
      await page.getByRole("button", { name: "Show all 40 hidden dependencies", exact: true }).click()
      await page.getByText("@react-pdf/part-27", { exact: true }).scrollIntoViewIfNeeded()
    },
    ready: "@react-pdf/part-27",
  },
  { path: PATH, name: "an Add only in pip ready to seal", before: both(answer(pipReady), check(PIP_ADD.add)), ready: "Ready to seal" },
  { path: PATH, name: "a failed add's Analyse", before: both(answer(failedAdd), log), ready: "Back to Check" },
]
