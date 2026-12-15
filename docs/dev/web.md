# Web

This page covers the React interface in `web/`: its routes, the frame and its places, the brand, the shared components, the tokens, the step bar, how screens follow a running job, and how to check a screen in a real browser. [Contributing](../../CONTRIBUTING.md#run-it-locally) shows how to run it.

## Stack

React 19 with TanStack Router and TanStack Query, Tailwind CSS 4, components from shadcn/ui in `web/src/components/ui/`, Vitest with jsdom for tests. The build goes to `web/dist/app`, which the Go binary embeds. Routes are not code-split: the interface ships as one bundle, so a click never waits for the server to send a screen.

The API types in `web/src/api/schema.d.ts` are generated from `api/openapi.yaml` by `pnpm -C web run generate`, which `just generate` also runs. Never edit that file by hand. `web/src/api/client.ts` wraps `fetch`: a response that is not 2xx throws a `ProblemError` carrying the problem body, and a request that never reaches the server throws the `UNREACHABLE` problem, shown as sealift is not reachable.

## Routes

`web/` holds two entries, built apart. The collection's is `web/index.html`, built to `web/dist/app` and served by `sealift`. The import role's is `web/import/index.html`, built to `web/dist/import` by `web/vite.import.config.ts` and served by `sealift import-server`. The import role serves nothing else, and its build holds no collection screen. `pnpm -C web run build` runs both builds.

The collection's routes are file-based, in `web/src/routes/`:

| Route | Screen |
| --- | --- |
| `/` | Home: Start a crossing, Needs you and In progress |
| `/update` | Update a project: the drop zone and the Check step, for a `package.json` or requirements files. `?from=<project>` opens it on that project's next crossing, with its name kept and no name field |
| `/projects` | Projects, newest crossing first or by name |
| `/projects/$projectId` | A project and its crossings, To carry and Reports |
| `/instance` | Instance: readiness, policy, signing key, appearance |
| `/settings` | Redirects to `/instance`, so an old bookmark lands there |
| `/crossings/$projectId` | One crossing on the step its state has reached: Analyse while its analysis has not finished, Review once it has, Seal while an export of it runs, failed or finished. A cancelled export returns to Review. `?analysis=<id>` names an analysis that is not the latest; `?step=check` or `?step=review` goes back to Check or Review |
| `/sessions/<project>`, with `/drop`, `/analysis`, `/review` or `/export` | Redirects, in `__root.tsx`, to `/crossings/<project>` and keeps `?analysis=`. `/drop` adds `?step=check` and `/review` adds `?step=review`, so a bookmark of an earlier session page lands on its crossing |

`WhenReady` wraps the root, so every route shows Preparing this instance until the instance is ready.

The import entry has its own tree in `web/src/import/routes/`, with its generated `routeTree.gen.ts` beside it. The server answers these paths with the shell, without a token, and 404 for any other path outside `/api` and `/healthz`:

| Route | Screen |
| --- | --- |
| `/` | Home: the greeting, Needs you, In progress and Done today |
| `/import` | Choose an archive; `?start=<key>` opens that archive's start panel |
| `/imports` | Imports |
| `/imports/$importId` | One import |
| `/instance` | Instance: the trusted key with Compare, your folders, appearance |

The import code sits in `web/src/import/` (entry, routes, API client) and `web/src/components/import/` (components). The API types come from `api/import.yaml` into `web/src/import/api/schema.d.ts`, and `pnpm -C web run generate` writes both schemas. The shell's policy allows no inline style and no `data:` URI, so the build inlines no asset, and a dialog of the import entry is a native `<dialog>`, because Radix Dialog adds a style element when it locks scrolling. `index.css` in the import entry lists the folders Tailwind scans, because that build's root is `web/import`.

A dropped file has no route until the crossing exists: its checks are state on the Update screen, and **Analyse** creates the project.

A pip crossing uses the same routes. Its Check reads the requirements files in the browser (`lib/requirementsPreview.ts`), its Review is `components/session/pip-review-screen.tsx` with the groups and reasons of `lib/pipReview.ts`, and Ready to seal adds the wheels per platform (`components/session/pip-wheels.tsx`). Review reads `review.yanked` from `GET /api/instance`, so a refused yanked release shows before **Seal**. **Replace files** opens `/update?from=<project>`.

## The frame

`components/frame/frame.tsx` draws every screen but the preparing one, for both roles: a sidebar of places, a top bar with the breadcrumb and the side label, then the page in `<main id="content">`, which **Skip to content** reaches first. A role passes its places, its Instance place and its crumbs:

| Role | Places | Crumbs |
| --- | --- | --- |
| Online | `ONLINE_PLACES` in `web/src/lib/places.ts`: Home, Projects; `ONLINE_INSTANCE` | `onlineCrumbs`: a crossing sits under Home and reads its name, a project under Projects with its name, Update under Home |
| Offline | `OFFLINE_PLACES` in `web/src/import/lib/places.ts`: Home, Imports; `OFFLINE_INSTANCE` | `offlineCrumbs`: Choose an archive (`Import`) under Home, an import under Imports |

The current place is the one whose address is the longest start of the path, so a crossing lights Home. The Online root passes the instance's `warning`, which draws a mark and a tooltip on Instance. The Offline root passes the signed-in user, drawn as initials (`initials`). The crumb for a project or crossing reads the same query cache entry as the page, so it costs no request.

## The brand

`components/frame/brand.tsx` holds the brand. `DEFAULT_BRAND` is the only place the defaults are written: `sealift`, `Online`, `Offline`, `PR`, no logo. `BrandProvider` gives a brand to the screens, sets the document title and sets `--brand-light` and `--brand-dark` from the accent. `usableAccent` keeps the accent for a theme only where `contrastRatio` measures 3:1 or more against that theme's page (`PAGE`), and the ink takes its place otherwise. `BrandMark` draws the deployment's logo from `/api/instance/logo`, or sealift's mark. `SideLabel` draws the globe or the plug with the side's name, and `ContactCard` names who to see after a failure. On the Online side `WhenReady` passes the brand from `GET /api/instance`. The import root passes `DEFAULT_BRAND`, because the import service serves no brand.

## The fingerprint

`components/fingerprint/fingerprint.tsx` shows a sha256 as one button with its first and last eight characters; a press opens the whole value in groups of eight, and a copy control beside it copies all 64. Its accessible name stays the same open and closed. `FingerprintCompare` is the field beside a trusted value: `normalizeFingerprint` drops a `sha256:` prefix, colons and spaces and lowers the case, and `compareFingerprint` compares character by character in the browser, which sends nothing. The Online Instance page, the Ready list, a project's archive and the Offline Instance page use it.

## The home blocks

`components/home/blocks.tsx` holds what both homes share. `PathCard` is a path the home starts; the lead one takes the brand's colour as its outline. `RowGroup` is a titled group of rows, newest first as given, showing ten rows, then Show all, which moves focus to the first row it showed; an empty group renders nothing, and `EmptyGroup` names an empty one in words. A `HomeRow` holds a name, a detail, an optional state with its tone (`ok`, `warn`, `bad`, `info`) and one action. `components/home/online-home.tsx` places each project's latest crossing in Needs you or In progress and polls every 5 seconds while one runs. `components/import/offline-home.tsx` places archives and imports in Needs you, In progress and Done today.

## The tokens

`web/src/styles/theme.css` sets every colour in light and dark: the page (`--bg`, `--canvas`), the inks (`--ink`, `--ink-2`, `--muted`, `--faint`), the lines (`--rule`, `--rule-2`, `--field`), the states (`--ok`, `--warn`, `--bad`, `--info`, each with a `-tint` and a `-line`), the severities (`--sev-*`), and `--brand`, which falls back to the ink. `.dark` holds the dark values, and the system's preference applies them when no class is set. `theme.test.ts` measures each text pair at 4.5:1 and each line, field border and severity mark at 3:1, in both themes. The older names (`--accent`, `--background`, `--line`, `--card`, `--severity-*`) remain as aliases of the new values, for the screens not yet redrawn: a new screen uses the new names. `web/src/styles/index.css` adds `.tinted-ok`, `.tinted-warn`, `.tinted-bad` and `.tinted-info`, a tint closed by its line on four sides, and `.figure` for a number the user reads for, in weight 600 with tabular digits.

## The step bar

`web/src/lib/sessionSteps.ts` computes the four steps from the project's latest analysis and the latest export of that analysis. Each step is `upcoming`, `available`, `running`, `done` or `failed`, and one is `current`. A failed, cancelled or interrupted analysis marks Analyse as failed. Review turns done only once an export exists. Every route renders the bar from this one function, so the rule lives in one place; `sessionSteps.test.ts` covers it.

## Following a running job

`web/src/hooks/use-job-events.ts` opens one `EventSource` on `/api/jobs/current/events`. The server names each frame after its kind, so the hook listens for `step`, `progress`, `candidate`, `log` and `end` one by one; a plain `onmessage` would receive nothing. It keeps the events whose `storeId` matches the id on screen and folds them into state with a reducer. On `end`, it calls the screen's `onEnd`, which refetches the project, so the screen reads the final state from the API. It sets no `onerror`: `EventSource` reconnects by itself after the server closes a finished stream, and the project queries poll as a fallback.

Two rules keep the screens steady while events arrive several times a second:

- Within one run, the nodes that show progress stay mounted. Only their props change. `Progress` in `components/ui/progress.tsx` is a plain element for that reason. A remount per tick makes the bar and the counter flicker.
- Across runs, the screen remounts. The analysis route renders `<AnalysisScreen key={analysis.id}>`, so a retry starts from a fresh reducer instead of showing the previous run's failed steps. `use-job-events.test.ts` documents both cases.

## The review selection

`web/src/hooks/use-selection.ts` holds the version chosen for each dependency, starting from `best`, and keeps it in `sessionStorage` so a reload does not lose it. `web/src/lib/reviewGroups.ts` sorts dependencies into four groups from the selection: the reasons block, updated, kept on its major and unchanged, so a row moves when its pick changes what it needs. `web/src/lib/exportSelection.ts` turns the selection into the export request; a retried export sends the same selection. [Ranking](ranking.md#the-review-groups) gives the grouping rule.

## The preparing screen

`components/preparing-screen.tsx` holds `WhenReady`, which wraps the Online root. It reads `GET /api/instance` every 3 seconds until `ready` is true, then shows the page and stops asking. Until then it shows Preparing this instance: the count ready, then one row per item the start prepares (Trivy, the CVE database, the signing key, pnpm and uv), with its version and its state, Ready, Preparing or Failed. A failed row shows the server's cause and a countdown to the next try, and the page adds `ContactCard`. `ReadinessList` draws the rows, and the Instance page reuses it. The screen has no button: the server installs and retries on its own. Each row's state is a polite status that stays mounted across polls, so a screen reader announces each change once.

## The reasons block

The server refuses an export that takes a dependency out of its line, or keeps a CVE that no version fixes, unless a reason covers it. `web/src/lib/requiredReasons.ts` reads the same answer the server checks: each selected candidate's `leavesLine`, each dependency's `family`, and each CVE's `fixedIn`. It asks one reason per family or lone jump, and one per dependency whose held version keeps a CVE with an empty or missing `fixedIn`. The export sends `includeProject: false`, so a dependency the selection leaves out holds its current version, and that version's CVEs count. `web/src/components/session/reasons-block.tsx` shows one field per reason above Export. Export stays disabled while a field is empty or breaks the archive's rule (one line, printable characters, 300 characters once trimmed), and the text before it names the missing ones: `2 reasons missing: react 19, html-minifier`. When the server still refuses, its words show above Export. `useReasons` in `use-selection.ts` keeps the reasons in `sessionStorage` under `sealift:reasons:<analysisId>`, beside the selection's `sealift:selection:<analysisId>`, so a retried export sends the same reasons. They reach the server only with an export request.

## The Instance page

`components/settings/instance-page.tsx` renders `/instance` from `GET /api/instance`, read-only. Ready reuses `ReadinessList` and puts `signing-key-section.tsx` in the signing key's place: the key's fingerprint from `GET /api/signing-key`, **Download public key**, which builds `sealift-public-key.pem` in the browser, and How to regenerate, which shows the command with a copy control. `policy-section.tsx` shows the policy as a description list under Set at deploy. Appearance holds the theme and, when the brand sets one, the accent with its ratio per theme. The page has no control that changes the instance. The import side's page is `components/import/instance-page.tsx`, from `GET /api/me`.

## Checks

```sh
pnpm -C web run typecheck
pnpm -C web run lint
pnpm -C web run test
```

`just web-check` runs all three. Tests sit next to the code they cover, as `*.test.ts` and `*.test.tsx`.

ESLint enforces a boundary on the import entry. Files under `web/src/import/` and `web/src/components/import/` may not import the collection's API client, routes, session, settings or project components, its failure, problem, route error, preparing, step bar and severity components, or `use-job-events`: such an import fails the lint. The frame, the brand, the fingerprint and the home blocks are shared. So does `dangerouslySetInnerHTML`: text from an archive, a manifest, MinIO or Nexus renders as a text node. The import client calls only `/api/me`, `/api/archives`, `/api/imports`, `/api/imports/{id}` and `/api/imports/{id}/retry`, and refuses any other path before it sends a request.

`web/tests/ui-gate.spec.mjs` loads each route in Chromium at 1024 and 1280 px, in light and dark, including a finished session and a session that does not exist. It fails on a serious axe finding, on horizontal overflow and on a control under 32 px. It builds the web and one `sealift` binary, then starts both roles from that binary. The collection listens on port 18080, with a data directory `web/tests/seed.mjs` writes. Change the seed when the files under `/data` change. The seed also lays out the pinned Trivy (a script that exits 0 and writes a report with no finding when asked for a scan or a conversion), its database's `metadata.json`, and the default pnpm and uv, in the folders `internal/tools` installs to. It reads their versions from the Go sources. The server is then ready without a download, and its stand-in for GitHub, the npm registry, the package index and OSV receives no request that a module of `web/tests/gate/` does not answer through `UI.serves`. The gate checks both. One test drives a real npm export through the screens. `web/tests/gate/export-real.mjs` seeds a finished analysis whose update ships three packages, and serves their tarballs. The test presses Seal on Review and downloads the three files to carry through their links. It then checks the signature against `GET /api/signing-key`, the archive against the manifest and each package against its sha512. `-g "npm export driven"` runs it alone. The preparing screen comes from `UI.answers`, which replaces `/api/instance` with a body captured once from the server started on an empty volume. The seed's second session, `reasons`, holds an analysis whose `candidates.json` and `ranking.json` are the bytes the rank step wrote: a React family, an express jump and an html-minifier CVE with no fix. `UI.sessions` loads its review screen with a selection written to `sessionStorage` first, once with every reason missing and once with a reason that holds a line break. CI does not run the gate. Install the browser once, then run it:

```sh
pnpm -C web exec playwright install chromium
pnpm -C web exec playwright test tests/ui-gate.spec.mjs
```

The import role listens on port 18090 and always runs its own server: the gate stops with an error when something already answers there. The server is the shipped `sealift import-server` with its token check on, and no flag or setting turns the check off. `web/tests/import-fixtures.mjs` gives it what a real deployment has. It generates an RSA key, serves the key set on port 18091 and a fake MinIO on port 18092, and writes a settings file with its key files. The gate mints one token per user, with `kid`, `iss`, `aud`, an `exp` one hour ahead and `preferred_username`, and sends it in `X-Access-Token` as the gateway does. Once the server answers `/healthz`, the fixtures write the import records. They do it then because the server's start ends every queued or running attempt as interrupted.

Each user stands for one state of the screens:

| User | MinIO | Import records |
| --- | --- | --- |
| `alice` | a listing of her archives | one of every state: queued, complete today so the home's Done today holds a row, running (attempt 2, 37 of 101 done, with an earlier attempt), complete with the archive removed, kept and with no removal recorded, incomplete with three failures of three kinds, refused with both digests, interrupted with 45 packages not finished, a refusal with a 1,000-character reason, a record written by v0.4.0 and an archive with a 1,024-byte key |
| `bob` | an empty folder | none |
| `carol` | no bucket | none |
| `dave` | answers 500 | none |
| `frank` | an empty folder | a folder that cannot be read, so the list answers 500 |

`IMPORT.routes`, in `web/tests/import-fixtures.mjs` beside the records it reads, names the route, the user, the text that shows the data arrived (`ready`), an optional control to press once it has (`open`) and an optional API path to hold until the checks are done (`hold`), so that the loading state shows. A test is titled `import <user> <path> <width> <theme>`. On every import route the gate also fails when the page requests `/api/projects`, `/api/settings` or `/api/jobs`, and when the browser reports a `securitypolicyviolation`. "MinIO not configured" needs a second server and stays in a Vitest test.

With `UI_CAPTURES` set to a folder, the gate saves each page there once its checks pass, as `<role>-<route slug>-<width>-<theme>.png`, full page and with animations off, for a reader to compare with the drawn screens:

```sh
UI_CAPTURES=/tmp/captures pnpm -C web exec playwright test tests/ui-gate.spec.mjs
```

Playwright's `-g` filter matches the file name before the title, so `-g "import "` selects the import role and `-g "^import "` selects nothing.

## Checking a screen in a browser

A unit test does not show that a screen renders the right thing once the real server answers. Before calling a screen done, drive it in a real browser against a real server, with Playwright or puppeteer:

- Start the server on a scratch data directory, and either `vite dev` or a production build served by the binary.
- Wait for the content you expect, such as a heading or a button label. Never wait for network idle: the event stream stays open, so the network never goes idle.
- Check the running, failed, cancelled and reloaded states, not only the finished one, and both themes.
- To check that a progress element does not remount, keep a reference to the node and assert that it is the same node after a few events, or watch its parent with a `MutationObserver` and count `childList` changes during a run:

```js
const bar = document.querySelector('[role="progressbar"]')
let swaps = 0
new MutationObserver((records) => {
  swaps += records.filter((r) => [...r.removedNodes].includes(bar)).length
}).observe(bar.parentElement, { childList: true })
// after the run: swaps must be 0, and document.contains(bar) true
```

A screenshot alone proves only that something rendered.

### The import screens

The import screens (`web/src/import/` and `web/src/components/import/`) are served by `sealift import-server`, so a local server does not exercise them: the gateway, the signed-in user and MinIO are part of what they show. Check them on the lab (`lab/README.md`) with `SEALIFT_IMPORT_IMAGE=sealift-import:dev`, which the lab's import services read, signed in through http://localhost:18440, and read the screen's words, not only its look:

- Records written by an older release still read: the old `import-data` volume shows `Not recorded` and the general next action.
- A wrong expected sha256 ends `Refused` with both digests, and starting again is allowed.
- A planted conflict ends `Incomplete`, names the package and Nexus's reason, and the retry completes after the version is deleted in Nexus.
- `docker compose pause nexus` during an import, then `docker compose restart import-server`, shows `Interrupted`; a retry after `unpause` completes.
- Deleting the `_oauth2_proxy` cookie and pressing `Refresh` shows `Your session has ended`.
- Another user sees none of these imports.
- Tab through each screen in both themes: every stop shows a focus ring, no target is under 32 px and the page does not scroll sideways.

Polling is by outcome: an import page refetches every 2 seconds while its latest attempt is queued or running, or is `complete` with no removal recorded, and Imports every 5 seconds while one import is queued or running. Archives reads the folder when the screen opens and on `Refresh` only.
