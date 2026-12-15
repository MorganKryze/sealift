# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog 1.1](https://keepachangelog.com/en/1.1.0/), and the project adheres to [Semantic Versioning 2.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Decide** offers **Use Python X and analyse again** when only a fix's Requires-Python holds it back. It moves a pip project's target to that Python through the new `PUT /projects/{id}/pip-target` route and analyses again. [Python projects](docs/python.md#wheels) describes the option.

### Fixed

- A pip release whose wheel fits the platform but whose Requires-Python refuses the target's Python names the Python it needs, such as Needs Python >=3.11.5, the target runs 3.11.2, in Review, **Decide**, a failed analysis and Check. It used to read wheels for other platforms only. [Python projects](docs/python.md#wheels) describes the case.
- Reading a pip chosen set while its resolve rewrote it could answer 500 "read the kept set". The read now opens the rewritten file again and returns its new version.
- An export refuses an npm package whose file name the import would refuse, such as a name starting with `-` or `~` or a file over 255 bytes, before it downloads anything, and names the package. It used to sign an archive the import refused whole.
- A pip requirement name may run to 214 bytes, as in a package lookup or an add. Real PyPI names reach 188 bytes. A longer name is refused without the line repeating it.

### Security

- The collection server's API and health routes answer with `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, so an answer opened as a page loads nothing. They used to carry the interface's policy, which allows scripts and styles from the server. The interface's pages and files keep their policy. [API](docs/dev/api.md) lists the headers.
- The web interface's development tooling no longer pulls vulnerable versions of minimatch, cross-spawn and zod. None of them ship in the built interface.

## [0.14.0] - 2026-12-11

### Added

- A project's crossings show the archive's size for a sealed crossing and why a failed one stopped, on one line. On the npm Review, each version a pin offers names its CVE ids, the most severe first.

### Fixed

- An analysis or a seal running when the server stops reads Analysis interrupted or Sealing interrupted, with **Start again**, as after a crash. It used to read stopped with no cause, and its log ended on `context canceled`.
- `sealift import` and `sealift import-server` name why a settings file, or a file it points to, cannot be read: `permission denied for uid <uid> gid <gid>` or `it is a directory`, where they said `cannot be read` alone. A `caFile` that is a directory now stops the start. [Troubleshooting](docs/troubleshooting.md) gives the fix for each.
- A cancelled, failed or interrupted export keeps the versions it was asked to seal. Review opens again on those picks, in any tab and after a reload, and **Start again** or **Retry** seals them, for npm, an add and pip. A tab where the picks changed after it read the seal keeps its own. It used to seal the proposal, or the picks one browser tab still held.
- A pip Review opened again on versions you chose, after a reload, in another tab or on a stopped seal's picks, shows the wheels, size, CVEs and advisories of the set those versions make. It used to show the proposal's, while the archive sealed the chosen set.

## [0.13.0] - 2026-12-10

### Added

- `ingress.auth.enabled` in the import chart, true by default, for a proxy outside the cluster that signs users in. Set to the boolean false, it renders the Ingress with no sign-in annotation and refuses a value left in `ingress.auth.url` or `ingress.auth.signin`. A null `enabled` reads as true, an unquoted `no`, `off` or `n` reads as false, and any other value, a quoted `"false"` included, fails the render. The install notes then say what the proxy in front must do: sign users in, set the header `token.header` names on every request in place of the client's value, and pass the renewed session cookie to the browser, with a 16k buffer for the sign-in answer. The service still checks every token against the realm's keys. With sign-in on, the chart now refuses a sign-in address that does not start with `http://` or `https://`.

### Changed

- The import chart is named `sealift-import`, as the image it runs, and publishes to `oci://ghcr.io/morgankryze/charts/sealift-import`. This is a breaking change for chart installs: the values add `nameOverride: sealift` first, then the Argo CD Application changes its `chart:` to `sealift-import` and its `targetRevision`, and keeps its name `sealift`. That line and that name keep the release's names, selectors and claim. Never replace the old Application with the new example named `sealift-import`: it renders a new, empty claim. Without the line, the release gets new names and an empty claim beside the kept one, which holds the import records. [The runbook](docs/runbook.md#from-the-sealift-chart) gives the steps.

## [0.12.0] - 2026-12-08

### Added

- A pip analysis proposes a version per pin, and its export ships the set a selection names: the pins as written for an empty selection, the proposed set, or a set the Review resolved for other choices, through the new `selections` routes. `review-check` answers `set-not-resolved` until that set is resolved. [API](docs/dev/api.md#chosen-pip-sets) describes it.
- A pip export rewrites the project's requirements files to the versions it ships, comments kept, and signs them in the manifest. The export lists them as `requirements`, and `GET /api/projects/{projectId}/exports/{exportId}/requirements/{name}` downloads one file while `.../requirements.zip` downloads them all.
- A pip Review opens on the proposal, with its pins in three groups: updated, kept on their major, and unchanged, and the packages pulled in. A pin's chevron opens its versions in place, with Proposed, the reason a version cannot be chosen, and **Jump** to the next major. [Python projects](docs/python.md#the-proposal) describes it.
- A choice that departs from the proposal shows Checking the set with your choices, and **Seal** opens once that set resolves.
- Sealed shows Update your requirements files, with each pin's lines before and after, its `--hash` rewritten or dropped, and **Download** per file or all of them.
- A pip import's page shows Requirements files with a **Download** per file for the import's own user, or `None kept:` and the rule when the list is not kept. [Importing](docs/importing.md#requirements-files) describes it.
- A pip CVE whose fix publishes no wheel for the target asks the reason a CVE with no fix asks, and the signed review lists it with its fixing version.
- Supply-chain signals. The analysis reads five facts about each package that enters: a new publisher, a provenance attestation gone or naming another repository, a name that looks like a popular one, a new package, and a new install script. Each package with a signal asks a reason in Review. [How sealift chooses](docs/how-sealift-chooses.md#supply-chain-signals) lists them and their sources.
- Check of an add shows signalled rows first, closed in amber, with each fact and its source.
- Review shows a Signals band in its Reasons block, such as `3 signals in 2 packages`. **Decide** on a signalled package shows the facts and offers **Carry** with a reason, **Keep** for a direct dependency, or **Pin** the offered version for a hidden dependency of an update.
- Check refuses a version that OSV's malicious-packages list names, and a pip release with no wheel for the target. A refused pip row offers **Use** `<name>-binary` when the index holds it with a wheel. [Python projects](docs/python.md#supply-chain-signals) describes the pip side.
- The signed manifest carries each signalled package with its facts, the day they were read, their source and its reason.
- The import report shows a Signals column and a Signals block. The audit counts the signals on each row, in amber, and its CSV writes each signal's dates as YYYY-MM-DD. [Importing](docs/importing.md#an-imports-report) describes them.
- `review.newPackage.days` (default 30) and `review.newPackage.versions` (default 3) in the policy file set when a package counts as new. Instance shows both and the date of each popular-names list. [Settings](docs/settings.md#review-rules) describes them.
- `SEALIFT_OSV_URL` points sealift at an OSV mirror. [Deployment](docs/deployment.md) describes it.

### Changed

- A pip package pulled in by the resolution no longer asks a major-jump reason. Its move is signed with the updates.
- A pip pin's major jump counts from the version the previous crossing held, else from the version its file pins.

### Security

- sealift asks OSV at Check, during the analysis and again before it seals. A version OSV lists as malicious never crosses, and an unanswered list stops the step with its cause.

## [0.11.0] - 2026-12-03

### Added

- An analysis that stops on a dependency the registry or the index does not hold names it, its version and the host, such as xlsx 0.20.3 not on registry.npmjs.org. **Analyse without** starts a new analysis that leaves those dependencies out, for 1 to 10 of them and fewer than half of the project's. The stored manifest does not change. [Troubleshooting](docs/troubleshooting.md#a-dependency-is-not-on-registrynpmjsorg) describes it.
- Review asks a reason for each dependency left out, and the export signs each one with the host that did not hold it and its reason.
- The import report lists the dependencies an archive does not carry under `Not in this archive`, with the host and the reason, and the audit and its CSV show each one. [Importing](docs/importing.md#an-imports-report) describes it.
- A refused import's page offers the one action its cause allows. **Retry** shows when this side now trusts another key than the one the attempt checked with, or when the cause was on this side; **Start again** when only the typed sha256 differed; **Import the new archive** when new files wait in the folder. Any other refusal says to carry a new archive into the folder. A refused archive's row on Archives offers `Open import` in place of `Start`. `again` on the import service's imports says which, if any. [Importing](docs/importing.md#what-a-refused-import-offers) lists them.

### Changed

- A pip pin the index does not hold reads `Not on <host>`, such as `Not on pypi.org`.

### Fixed

- Review no longer reads Ready to seal while the instance prepares its tools, for an add, an update or a pip project. It reads This instance is still preparing its tools, names the tools it waits for, keeps **Seal** disabled, and opens it once the tools are ready, with no reload. [Adding packages](docs/adding.md#seal) describes the wait.
- **Follow their preparation on Home**, on a notice that the tools are not ready, now opens Preparing this instance. It used to land on Home with nothing to follow.
- A pip export on a server with no package index is refused before its reasons are asked. API callers, and an add's Review through `review-check`, now see `this server is not set up to export pip projects` first. They used to be asked every reason, then refused.
- An analysis still waiting in the queue when the server restarts is kept. Its Analyse step reads Analysis interrupted, then The server restarted before it started. **Start again** queues it with its request, an add's packages and moves included. It used to vanish from the session. `neverStarted` marks it in the API. [Troubleshooting](docs/troubleshooting.md#an-analysis-shows-analysis-interrupted-after-a-restart) describes it.

### Security

- The collection server sends the import service's `Content-Security-Policy`, `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff` on every answer, so its pages load scripts, styles, images and fonts from their own origin only and no other site can frame them. The page carries one style nonce per response, and no cache may keep it. [Deployment](docs/deployment.md#reverse-proxy) says what a proxy in front must leave alone.

## [0.10.0] - 2026-12-02

### Added

- The image `ghcr.io/morgankryze/sealift-import` runs `sealift import`, `sealift import-server` and `sealift rollback-list` for the air-gapped side. It holds one binary with no capability on Debian 12 slim, with no Node and no Python, at 153 MB against the exporter's 419 MB on amd64. [Deployment](docs/deployment.md#the-images) describes both images.
- `sealift rollback-list <import.json>` lists what one import published, what it may have published and what it never uploaded, from the importer. [The runbook](docs/runbook.md#the-rollback-list) runs it in the pod.

### Changed

- The import roles leave `ghcr.io/morgankryze/sealift`, which now runs the collection role only. This is a breaking change for import deployments: they change their image name to `ghcr.io/morgankryze/sealift-import` and nothing else. A deployment that bumps only its tag stops at start with `sealift: this image runs the collection role; sealift import-server runs from ghcr.io/morgankryze/sealift-import`. [Deployment](docs/deployment.md#from-090) gives the steps.
- The chart's default image is `ghcr.io/morgankryze/sealift-import`.
- The chart's network policy check prints a resolve line, then a connect line, and runs from the importer without Node.

### Removed

- The chart's `files/published.mjs`. `sealift rollback-list` replaces it.

## [0.9.0] - 2026-12-01

### Added

- Each import has a report at its own address, `/reports/<importer>/<import id>`, which any signed-in user can open, read only: the packages in Nexus, the known CVEs before and after by severity, each CVE left and each major jump with its reason, the changes and the archive's integrity. The import's page, its retry and its cancel stay the importer's. [Importing](docs/importing.md#an-imports-report) describes it.
- Audit lists one month of every user's imports, with each one's CVEs before and after, what it carried with a reason, its importer and its result, and a total over the imports complete in Nexus. **Export CSV** saves the same figures with the report addresses and the time zone of the dates, and guards every text cell against formulas. [Importing](docs/importing.md#audit) describes it.
- The pull request comment of a completed import ends with the row `Import report` and the report's address, and the done page offers **Open the report**.
- `GET /api/reports/{user}/{importId}` and `GET /api/audit` on the import service, for any signed-in user. [API](docs/dev/api.md#reading-a-report-and-the-audit) lists their fields.
- `review.peerMismatch` in the policy file: by default, an npm add that brings a package whose peer range excludes the project's version needs a reason for it, and `refuse` stops such an export whatever its reason. `GET /api/instance` reports it. sealift 0.8.0 does not know the key and refuses to start on a policy file that sets it. [Settings](docs/settings.md#review-rules) lists it.
- `POST /api/lookups` reads the npm registry or the package index for one package: the version the instance would take, its licence, its publisher and its CVEs. `POST /api/adds` queues the analysis of packages added alone or to a project, and its export signs each package the add brings and each peer conflict with its reason. [API](docs/dev/api.md#analyses) lists both routes.
- `POST /api/projects/{projectId}/analyses/{analysisId}/review-check` answers what an export would say of a request, the reasons it needs, its refusals and what it would sign, without queueing it. [API](docs/dev/api.md#checking-a-request-before-the-export) describes it.
- The import report of an add's archive lists the packages the add brings and each peer conflict with its reason, and the audit and its CSV show each peer conflict an import carried.
- Add only brings npm or pip packages across with no project, and Add to a project adds packages to a project's set. Check shows each package's version, release date, publisher, licence, known CVEs and, for a project, what it pulls in; it stops on an unknown name, a version too new for the instance and a peer the project lacks, and states a conflict with a peer the project holds first. Analyse, Review and Seal follow as for an update, and Review asks a reason for each peer conflict, each known CVE with no fix, each major jump and each yanked pip release the add brings. [Adding packages](docs/adding.md) describes it.
- Instance lists the peer conflict rule beside the other review rules.
- The signed review of an export, npm and pip alike, carries the date of the CVE database its counts come from, and the report shows it under Integrity. The imports of 0.7.0 and 0.8.0 still read such an archive.

### Changed

- The Online home offers an Add card beside Update.
- The import service keeps the signed review an import read, once per import, with each item carried with a reason and the sha256 the import measured. [Archive format](docs/dev/archive-format.md#what-the-import-service-keeps) lists what it keeps.

### Fixed

- A release image stamps its own version in each export's manifest and on the import report. The 0.8.0 image read `dev`. `sealift version` prints the version, and the release build checks it on both platforms before it publishes the chart.
- The signed review of an npm add to a project counts as unchanged the project's packages the add leaves as they were, the figure Review shows. It signed 0.
- A refused add, export or review check no longer starts its reason with `jobs: `.
- Check in Add to a project stops a package the project already holds with `<name> is already in the project. Update moves it.`, where Analyse used to fail on it.
- An analysis stopped by a server restart says once that your package.json or requirements files are kept.
- Review of an add shows one Remove button for a package that two refusals name.
- Imports and the other lists read their times on a 24 hour clock, as the report does.
- At phone width, an import's row on Imports stacks its result and counts under its name, where they overlapped the date.

## [0.8.0] - 2026-11-27

### Added

- sealift prepares itself at start, with no click: it installs the Trivy release its binary pins, downloads the vulnerability database, checks the signing key, and installs the pnpm and uv versions the default targets name. A failed step keeps its cause and tries again every minute. [Deployment](docs/deployment.md#readiness) describes it.
- A policy file, named by `SEALIFT_POLICY`, sets the npm and pip target defaults, the minimum release age, the resolve and download parallelism, and the brand: name, logo, accent, side labels, review word and contact. sealift refuses to start on an unknown key or a value out of range, and names the file, the key and the rule. [Settings](docs/settings.md) lists every key.
- `deploy/connected/compose.policy.yaml` mounts a policy folder read-only, and `deploy/connected/policy/policy.yaml` is an example with every key commented out.
- `GET /api/instance` reports readiness, item by item with each cause, the policy in effect, the brand and the tool versions. `GET /api/instance/logo` serves the policy's logo.
- `GET /livez` answers 200 while the server runs, for a liveness probe.
- The home shows Preparing this instance, with each item and its state, until the instance is ready, then opens by itself.
- Each dependency names its jump: the best version outside its current line, which sealift does not propose. [How sealift chooses](docs/how-sealift-chooses.md#the-jump) describes it.
- Families: dependencies whose jumps must move together, read from the jump's peer dependencies and from `@types` packages, such as `react 19` for react, react-dom and `@types/react`.
- An export that takes a version outside its line, or keeps a CVE that no version fixes, needs a reason for each family, lone jump or dependency. The review screen asks for them above **Seal**, which stays disabled until each is written, and the server refuses an export without them.
- The signed `manifest.json` of an npm export carries a `review`: CVE totals before and after, updates, kept dependencies, jumps with their reasons, and each CVE the project keeps with its fixing versions or its reason. The import of sealift 0.7.0 imports such an archive as before, and a review an import cannot read never refuses an archive. [The air gap](docs/air-gap.md#the-review-in-the-manifest) describes it.
- Each CVE in an analysis keeps the package Trivy found it in and the versions that fix it.
- Three review rules in the policy file: `review.proposeOtherMajors`, `review.majorJump` and `review.cveWithoutFix`. By default, proposals stay in their line and a jump or a CVE without fix needs a reason; `refuse` stops such an export whatever its reason. [Settings](docs/settings.md#review-rules) lists them.
- An info button explains CVE, a severity and major jump where each first appears on a screen, in two sentences with a link to its section of [How sealift chooses](docs/how-sealift-chooses.md#terms).
- An analysis answer carries `advisories`: for each CVE id it lists, the title, a short summary and the publication date from the Trivy report, for npm and pip. An analysis from an earlier release answers without them.
- `review.yanked` in the policy file: by default, a pip export that carries a release its index yanked needs a reason for it, and `refuse` stops such an export whatever its reason. `GET /api/instance` and the Instance page report it. [Settings](docs/settings.md#review-rules) lists it.
- A pip crossing in the web, from requirements files dropped on Update: Check reads each file and its five checks, and shows the target with the two commands that read it on an Offline machine. Analyse shows the pip steps and each failure's cause. Review compares the set with the previous crossing of the same project and asks each reason. Ready to seal counts the wheels per platform, and Sealed counts the wheels. [Python projects](docs/python.md#cross-in-the-web) walks through one.
- Info buttons explain a yanked release, a wheel and the target where each first appears, with a link to its section of [Python projects](docs/python.md).
- Decide shows a What the flaw does row: the title and publication date of the advisory behind each CVE the dependency carries, for npm and pip.
- Under `review.yanked: refuse`, Review shows each yanked release as refused by the instance before **Seal**, and asks no reason for it.
- Cancel an import from its page. A queued import leaves the queue at once; a running one asks first, finishes the package in flight and stops. The packages already in Nexus stay there, and **Retry** publishes the rest. `POST /api/imports/{importId}/cancel` does the same.
- Each cause of a failed import has its own **Retry**, which uploads that cause's packages alone. `POST /api/imports/{importId}/retry` takes the packages to upload in `packages`.
- A completed import shows a comment to paste into the pull request that asked for the packages: packages in Nexus, updates, known CVEs before and after, reasons, major jumps and the archive's sha256, read from the signed review.
- A queued import shows how many imports wait or run ahead of it.
- The import home names each archive by the crossing its signed manifest records, such as `sealift-demo · 27 Nov`, once its signature verifies.

### Changed

- `/healthz` is a readiness check: it answers 503 with the names of the missing items until every one is ready, then 200. Use `/livez` for liveness, or an orchestrator restarts an instance that is still downloading.
- `deploy/connected/compose.yaml` gives the first start 10 minutes before a failed healthcheck counts, and checks every 5 seconds until the first success. `start_interval` needs Docker Engine 25 or later.
- Settings that 0.7.0 saved in `private/settings.json` still apply, and a value the policy file sets wins over them. The start log names each key the file overrides. sealift reads that file and never writes it, so a new volume holds none, and 0.7.0 still reads it after a rollback.
- Once the pinned Trivy is active, the start removes every other Trivy version from the volume. An analysis is refused while another version is active.
- `sealift signing-key regenerate`, run in the container or pod as the image's user, replaces the signing key. It prints the new public key, its sha256 and the replaced key's sha256, and refuses a key file another user owns. The running server signs the next export with the new key, with no restart. [Deployment](docs/deployment.md#regenerate-the-key) describes it.
- `SEALIFT_NPM_REGISTRY` now also serves the download of pnpm.
- A new look, in light and dark: every colour reaches its contrast in both themes, states show as closed tinted rows, and figures read in bold.
- Both sides open in one frame: a sidebar of places, Home and Projects on the connected side, Home and Imports on the import side, with Instance at its foot, and a top bar with the breadcrumb and the side's name. [Workflow](docs/workflow.md#the-frame) describes it.
- The connected home opens on Start a crossing, with Update, then Needs you, for a review that waits or a crossing that failed, and In progress. A crossing is named after its project and its day. Past sessions and New session are gone.
- The import home greets the user and lists Needs you, In progress and Done today. The archive list becomes Choose an archive, reached from Import. [Importing](docs/importing.md#home) describes it.
- Projects lists every project with its latest crossing, by date or by name. A project's page lists its crossings, with To carry and Download all for the three files to carry, and Reports with Open.
- Instance replaces the Settings panel on both sides, read-only: readiness, the policy and the signing key's sha256 on the connected side, the trusted key with Compare on the import side. The connected page has no Regenerate key button: How to regenerate shows the command to run in the container. [Settings](docs/settings.md#the-instance-page) describes it.
- The connected side draws the brand: its name, logo, side label and accent, where the accent reaches 3:1 against the page. The import side keeps the defaults.
- Proposals stay in each dependency's current line by default, the range npm's caret gives its current version. express 4.17.1 no longer gets 5.1.0 proposed: it stays in major 4, and 5.1.0 is its jump.
- The `major-jump` signal follows the line below 1.0.0: 0.18.0 to 0.19.0 carries it, with the evidence `leaves 0.18.x`.
- A reason may hold the no-break spaces of French and CJK typography (U+00A0, U+202F, U+3000), on the review screen and in the signed review.
- A name listed twice, one entry in a family and one jumping alone, asks one reason for its jumps.
- A pip export asks one reason per package for a major jump since the previous crossing, a CVE that no version fixes and a yanked release. An export that lacks one, or sends a reason that repeats another or covers nothing, gets a 400 that names each. An API client that exported such a set without reasons now gets that 400. Under `refuse`, each rule stops such a set with a 409 that names its packages, whatever reasons it holds.
- The signed `manifest.json` of a pip export carries its review: CVE totals before and after, each changed pin, each major jump with its reason, each CVE the set keeps with its fixing versions or its reason, the unchanged count, and each yanked release with the index's reason and the one given. `summary.md` lists the yanked releases the archive carries. The archive's bytes stay the same whatever the reasons.
- A pip package with no wheel for the target is listed in a done analysis instead of failing it, and that analysis's export is refused with a 409 that names each such package. A package with no wheel that another package needs still fails the analysis at resolve.
- With the project tree, the CVEs with no fix in the packages its lockfile holds, transitive ones included, go through the same check as a selection. A package no dependency's own scan names counts for each direct dependency whose tree in the lockfile holds it, and the review lists its CVE under that dependency. A package the lockfile places under no direct dependency refuses the export.
- An export request holds at most 10,000 reasons, 10,000 selected dependencies and 10,000 dependencies per reason, each name at most 214 bytes; a request past a bound gets a 400 that names it. A JSON request body over 16 MiB, or a project upload over 41 MiB, gets a 413, and a body that is neither JSON nor a multipart upload gets a 415.
- A CVE's fixing versions longer than 256 bytes are shortened at a version boundary in the signed review, instead of failing the export. The Trivy report in the archive keeps the full list.
- An analysis made by sealift 0.7.0 recorded no fixing versions, so an export from it counts each CVE as one without fix and asks a reason for it. A new analysis records them.
- A pip analysis made by sealift 0.7.0 named its yanked releases in its warnings only, so an export from it asks no reason for them and `review.yanked: refuse` does not stop it. A new analysis records them.
- The Update flow is redrawn in four steps, Check, Analyse, Review and Seal. Check runs three checks on the `package.json` and reads Compliant when all pass. Analyse shows the live log, and a stopped analysis names its cause with the one action that clears it. Review groups packages as updated, kept on their major and unchanged, asks each reason in a Decide or Jump panel, and reads Ready to seal once none is missing. Seal builds the archive on the same page and ends on Sealed with the files to carry; Done opens once a download starts. [Workflow](docs/workflow.md) walks through each screen.
- A crossing lives at one address, `/crossings/<project>`, with `?analysis=` and `?step=`. Links to the earlier `/sessions/` pages still open, on the same crossing at the step they named.
- The Offline screens are redrawn. The home holds a Compliant chip with the checks that passed and a refused panel that names the cause and what to do. An import page follows the steps Check, Publish and In Nexus, groups a failure by cause with the action that clears it, and ends on Done with its checks and a Compare against the connected side. [Importing](docs/importing.md) walks through them.
- The import service checks each archive's signature when it lists the user's folder, so a refused archive shows on the home before anyone presses Import. The import checks it again when it starts.

### Removed

Each removed route below answers 410 Gone, with Problem Details that name what replaces it.

- The setup screen and its install button: the start installs what it showed.
- The settings form: the policy file replaces it.
- `GET /api/tools`: `GET /api/instance` reports the same versions, with readiness.
- `POST /api/tools/trivy/update`: the start installs the pinned Trivy.
- `POST /api/tools/trivy/activate`: sealift runs the pinned Trivy only.
- `POST /api/tools/trivy/db/update`: the start refreshes the database, and so does each analysis.
- `POST /api/tools/uv/install`: the start installs the default pip target's uv, and an analysis installs another target's uv.
- `PUT /api/settings`: the policy file sets every value. `GET /api/settings` stays, read-only.
- `POST /api/signing-key/regenerate`: `sealift signing-key regenerate` replaces the key from the container or pod. `GET /api/signing-key` stays.

### Fixed

- An import refused because the sha256 typed at its start differs now says the archive matches its manifest and asks to check the value copied from the Sealed page, instead of asking to download a good archive again.
- A project left with no analysis, such as one whose queued analysis was cancelled, shows Analyse on its page and on its Check step, and analyses the files it holds. Before, a new upload was the only way on.
- A version whose `engines` held a value that is not a string, such as `"npm": 7`, lost its Node range too and could be proposed for a Node it does not support. Its Node range now counts.
- A version whose `engines.node` is not a string, such as `18` or `[">=18"]`, is flagged as a Node mismatch, as pnpm 10 and 11 match no Node against it. It used to read as a version with no Node range.
- An analysis with the project's own lockfile failed when that lockfile gave a package `engines` holding an object or a list, which pnpm 10 and 11 write. Such engines now read as a packument's do: a `node` value that is not a string counts as a Node mismatch.

- Cancelling an analysis still waiting in the queue keeps it in the session as Analysis cancelled, with Start it again. It used to vanish and leave No analysis yet with no action. For a pip project, the API keeps the cancelled record the same way.
- Cancelling an export still waiting in the queue keeps it as Export cancelled, with Start the export again. Before, the session dropped it without a word.
- An analysis or an export waiting for another job reads Waiting for another job, with no step in progress and no package counters, instead of looking like the running one.
- A second analysis or export of one project queued in the same second stays in the session's history and opens by its link. It used to vanish once it ended, and opening it answered an error.
- Analyses or exports of one project queued in the same second list in the order they were queued. With three or more, they used to list in a random order, so a session could show an older analysis as its latest.
- Imports of one user started in the same second list in the order they started. They used to list in a random order, so the Imports screen could show an older import first.
- An analysis that fails before its first step, for example when sealift cannot write its log, shows the cause under What went wrong. It used to show Analysis stopped with nothing under it.
- On the home screen, a past session whose analysis or export waits in the queue reads Waiting for another job. It used to read Analysing or Exporting.
- A project whose target names another pnpm version than the default target resolves with that pnpm. It used to download that version, then resolve with the default target's pnpm.
- pnpm resolves through `SEALIFT_NPM_REGISTRY`. It used to resolve through the public registry unless `NPM_CONFIG_REGISTRY` named the mirror too. `NPM_CONFIG_REGISTRY` no longer reaches pnpm: remove it from your deployment.
- A request with a method an `/api` route does not serve, such as `DELETE /api/instance`, answers 405 with an `Allow` header naming the methods it serves. It used to answer 404. An unknown `/api` path answers 404 as Problem Details, in JSON like every other API error.
- Deleting a project answers 409 only while one of its analyses or exports is queued or running. A working directory left by a stopped job used to answer 409 until the next restart. The delete now removes it with the rest. An analysis or export started during the delete is refused with 404: it could recreate part of the deleted project, or make the delete fail with 500. In ephemeral mode, such a directory also kept its project and the shared caches until the next restart. Erasing such a project now empties the shared caches at once when no other job runs, and the sweep erases it once the idle delay has passed.
- A failure cause, an analysis warning and the evidence of a candidate that does not resolve, on screen and in the API, name a file in the data volume by its path inside the volume, such as `private/signing-key.pem`. Some of them used to carry the server's full path. This applies to analyses run after the upgrade: a finished analysis keeps the text it stored. The server log keeps the full error of a failure cause: it gets one warning per failed job, with the job's id and kind.
- An npm export failed when it held two packages that npm pack names alike at one version, such as `@a/b` and `a-b` at 1.0.0. Each scoped package of such a pair now ships as `a~b-1.0.0.tgz`, and the signed manifest names that file, so the import of sealift 0.7.0 publishes both. An export without such a pair keeps the same archive bytes.

### Security

- The image takes the Debian security fixes published after its base image was built, which closes CVE-2025-6020 in linux-pam.
- Trivy is trusted by the sha256 built into sealift for each architecture, and no longer by the checksums file of the same release. sealift asks GitHub for the pinned release only, never for the latest one, and installs nothing when the download's sha256 differs. A mirror set in `SEALIFT_GITHUB_API` can delay Trivy and cannot swap it.
- No route installs a tool or forces a release younger than the minimum release age, so the cross-site and DNS-rebinding exposure of the install routes is gone with them. A project's target can still name another pnpm or uv, and both are held to the minimum release age.
- `SEALIFT_NPM_REGISTRY` must be `https`, or `http` on a loopback host, since pnpm's integrity comes from that registry. `SEALIFT_ALLOW_HTTP_REGISTRY=true` admits a plain `http` registry elsewhere, with a warning at start.
- The policy's logo must be a regular PNG or SVG file of at most 256 KiB, and is served with a `Content-Security-Policy` that blocks scripts and `X-Content-Type-Options: nosniff`. A contact address must be `https:` or `mailto:`, and brand text with a control character is refused.
- An analysis refuses an npm package document over 256 MiB and names the package, where it used to read a document of any size into memory. A request to the npm registry gives up after 5 minutes, so a registry that stops answering mid-response can no longer hold an analysis forever.
- A failed download or package lookup from a registry whose `SEALIFT_NPM_REGISTRY` URL carries a user and password no longer stores them in the job's cause or in an analysis warning, on screen and in the API. The server log no longer gets them either. This applies to analyses run after the upgrade: a finished analysis keeps the text it stored.

## [0.7.0] - 2026-11-23

### Added

- pip projects through the API: requirements files resolved together at the interpreter's exact version, scanned, one wheel recorded per package. No screen opens them yet. [API](docs/dev/api.md#pip-projects) describes them.
- `sealift import` publishes a pip archive to the pypi hosted repository that `nexus.pip` names. It checks each wheel's signed digests, its `METADATA` and its file name, uploads only the wheels Nexus lacks, and reads each upload back. Without `nexus.pip` in the settings, it refuses a pip archive before reading it. [Archive format](docs/dev/archive-format.md#importing-a-pip-archive) describes the checks and the report.
- The import service lists and imports archives from `packages/pip/` beside `packages/npm/`, and refuses an archive whose manifest belongs to the other folder. The MinIO service user needs list, read and delete on `packages/pip/` too; with the old policy, every list shows that `packages/pip/` could not be listed.
- The chart takes `nexus.pipRepository` and an optional `nexus.pipUser`. With `nexus.pipUser` set, the Secret also holds `nexus-pip-password`.
- The import screens show a pip archive's Python version and glibc.
- pip exports through the API: a signed archive of the analysis's wheels, with its manifest in format version 3 and the four reports. No screen exports them yet. [API](docs/dev/api.md#pip-exports) describes them.
- The runbook, the request to the administrators and a Python projects page cover pip: the pypi repository with three privileges, the MinIO policy for `packages/pip/`, and an install from Nexus. [Python projects](docs/python.md) walks through one.

### Changed

- The request to the administrators asks for three privileges on the pypi repository in place of five: browse, read and edit. A second Nexus user for pip, `nexus.pipUser`, keeps the npm role as it is.
- The image carries Debian's `python3`, which uv needs to resolve pip projects at the target's exact version. The image grows by about 73 MB.
- sealift refuses to start when `projects/` in its data directory is a symbolic link, with `store: <dir> must be a directory, not a link`. Mount the other disk at `projects/` itself instead of linking to it.

### Security

- Installing uv, or installing or updating Trivy, is refused with a 403 when the request comes from another site, carries no JSON body, or sends an `Origin` that differs from its `Host`. Behind a reverse proxy, pass the browser's host header through, as the nginx example under [Reverse proxy](docs/deployment.md#reverse-proxy) does, or these installs fail from the setup screen.
- In the published image, sealift opens the files pnpm, uv and Trivy leave only when they are regular files, and creates its own files there only where none exists. A compromised tool could otherwise have made sealift copy the private signing key into a folder the tool can read, overwrite a file through a link, or hold the job queue and the next start on a FIFO.

## [0.6.2] - 2026-11-19

### Added

- An ephemeral mode for the collection side. With `SEALIFT_EPHEMERAL=1`, a project and the caches it filled are erased from the export screen, or after `SEALIFT_EPHEMERAL_IDLE` minutes without activity (60 by default). Project ids no longer name the project, and `deploy/connected/compose.ephemeral.yaml` keeps projects and caches in RAM. [Deployment](docs/deployment.md#ephemeral-mode) describes it.

## [0.6.1] - 2026-11-19

### Fixed

- On a host whose Docker daemon sets `no-new-privileges` for every container, analyses and the Trivy database install failed with `operation not permitted`. `deploy/connected/compose.yaml` now turns the option off by name, and sealift logs an error at startup when it runs with the flag set.
- A failed request whose answer carried no readable detail, such as one a proxy rewrote, showed only "Request failed". The notice now gives the HTTP status and points to the container's log.
- `summary.md` printed the analysis' own picks as its After row, even when the export selected other versions. It now prints three rows: the whole project before, the project once the selection applies, and the packages in the archive. With the project tree included, the archive also holds the old versions, so its row can match Before.

### Security

- Activating a Trivy version refused nothing but an uninstalled one, so a request could point the active Trivy at another directory. A version must now be a release number.
- The image no longer carries the npm, npx, corepack and yarn that its Node base bundles. sealift never called them, and their dependencies held fixable high-severity CVEs. Each image build now fails on a fixable high or critical CVE.

## [0.6.0] - 2026-11-19

### Added

- A Helm chart for the import service, published beside the image at `oci://ghcr.io/morgankryze/charts/sealift` with each release. It runs one non-root pod, keeps `/data` on a claim that Helm and Argo CD leave in place, takes its credentials from one Secret you create, signs users in through ingress-nginx and admits only the ingress controller's namespace through a NetworkPolicy. It refuses to render while a value is missing or still a placeholder, and names the key. [Helm chart](docs/helm.md) describes it.
- `deploy/connected/compose.yaml` starts the collection role with the hardening of the deployment page, and `deploy/argocd/` holds an Argo CD repository Secret and an Application for the chart, neither with a credential.
- The chart carries `files/published.mjs`, which lists from an import's record every package that any attempt published, apart from the ones that may have landed, for an administrator's rollback in Nexus. [The runbook](docs/runbook.md) gives the commands, the checklist for a first install, and the worst cases on a shared Nexus repository.
- A request to the administrators that lists the MinIO, Nexus and Keycloak rights and the infrastructure the install needs: [Request to the administrators](docs/admin-request.md).
- The settings file's `token` section takes an optional `header`, the header that carries the access token behind a gateway. It defaults to `X-Access-Token`. `Authorization`, `Cookie` and `Host` are refused, and the service reads that one header only.
- sealift generates an Ed25519 signing key on first start and keeps it in its data volume. Settings shows the public key and its public key sha256, copies and downloads the public key, and regenerates the pair behind a confirmation. `GET /api/signing-key` and `POST /api/signing-key/regenerate` serve it; the private key never leaves the volume, and a regenerate from another site is refused.
- The import screens, served by `sealift import-server` behind the gateway: Archives lists the archives in your MinIO folder and starts an import, Imports lists the imports you started, and an import shows its stages, its report per package, how it ended and a retry card that says what each failure needs. [Importing](docs/importing.md) describes them.
- `sealift import-server` serves its own screens: Archives at `/`, Imports at `/imports` and an import at `/imports/<id>`, with the header and the Settings sheet. The files need no token, every other path outside `/api` and `/healthz` answers 404, and every answer carries a Content-Security-Policy and framing headers.
- The import screens show the trusted public key sha256 in Settings and on each import, and the signature's ETag beside the archive's and the manifest's.
- A failed package names its kind (`conflict`, `nexus`, `source`, `interrupted`, `mismatch` or `local`), and the report says whether the archive passed its checks (`archiveChecked`), in the import service and in `sealift import -report`. A report written by 0.4.0 has neither field.
- `SEALIFT_GITHUB_API` sets the GitHub API address the Trivy release lookup uses. Unset keeps `https://api.github.com`. sealift refuses to start on an address that is not `https` (or `http` on localhost) or that carries credentials.
- `SEALIFT_GITHUB_TOKEN` authenticates the Trivy release lookups against the GitHub API, which lifts the anonymous rate limit that answers `403` on a shared address. The token goes to the API address only.

### Changed

- `sealift import` and `sealift import-server` refuse an archive unless its manifest carries a valid Ed25519 signature by the key in `publicKeyFile`. `signatureKeyFile` is gone from the settings, `sealift import` takes `-signature`, and archives from 0.4 are refused as unsigned. The import report names the trusted key as `publicKeySha256`.
- Every export writes `manifest.json.sig`, an Ed25519 signature of `manifest.json`, and the archive no longer carries `signature.key`. The done screen says which key signed the export.
- A refused import no longer blocks a new import of the same archive, so a mistyped sha256 can be corrected by starting again. An import that is queued, running, incomplete or interrupted still does, whatever refused imports of that archive come after it.
- The import service lists an archive as importable only beside its `manifest.json` and `manifest.json.sig`, guards all three objects against a change in MinIO and removes all three after a complete import.
- `GET /api/me` on the import service also names the user's `bucket` and `folder`.

### Removed

- The signature key setting: the Settings section and the setup field are gone, and an export no longer needs a key typed in. A `settings.json` from 0.4 loses its `signatureKey` on the first start.

### Fixed

- An analysis that a restart interrupts now stays listed as interrupted instead of disappearing.

### Security

- pnpm and Trivy receive only an allowlist of the server's environment: `PATH`, `HOME`, `TMPDIR`, `TZ`, `LANG`, the locale, CA and proxy variables, and the `NPM_CONFIG_`, `PNPM_`, `NODE_` and `TRIVY_` prefixes.
- The analysis log no longer shows the user and password of a URL that pnpm prints.
- An analysis refuses a pnpm lockfile whose package names or versions are not safe to use in a path.
- An archive is no longer trusted for carrying a key of its own: the import side checks the manifest against the public key it was given, so a copy of the archive that someone altered on the way is refused.

## [0.4.0] - 2026-11-06

### Added

- The `sealift import` command, in the published image: it checks an archive against its manifest and signature key, then publishes its npm packages to a Nexus repository. It never overwrites a version Nexus holds with other bytes, and exits 1 when any package failed. `-report` writes the result as JSON.
- The `sealift import-server` command, a service that checks each request's token against the realm's signing keys and names the signed-in user at `GET /api/me` and lists the archives in the user's MinIO folder at `GET /api/archives`. It needs a `token` section in the settings file; a `minio` section turns the archive list on.
- `POST /api/imports` on the import service queues an import of an archive in the user's MinIO folder, and `GET /api/imports` and `GET /api/imports/{importId}` follow it. Imports run one at a time. Each package's state is stored as soon as it ends, and stopping the service ends the running import as `interrupted`. An archive that stops downloading partway ends `incomplete`, never `refused`.
- `POST /api/imports/{importId}/retry` adds an attempt to an import. A retry reads every package from Nexus again and uploads only what Nexus no longer serves. When an attempt ends `complete`, the service removes the archive and its manifest from MinIO after checking that both are unchanged; a failed removal keeps the archive and shows the reason, and `archiveRemoved` tells whether it went. An attempt that ends any other way removes nothing.

### Changed

- The import roles, `sealift import` and `sealift import-server`, run from a copy of the binary that holds no capability, built to run under `--cap-drop ALL`, which the operator sets in the compose file or on the `docker run` line. The collection role keeps its own.
- The export refuses a package whose tarball holds data after its end-of-archive marker, which pnpm refuses at install.

## [0.3.0] - 2026-11-05

### Added

- A user guide under `docs/`: getting started, each screen of a session, how sealift chooses a version, the settings, the air gap, deployment, troubleshooting and a FAQ.
- Developer documentation: a contributing guide, and pages on the architecture, the ranking, the API, the archive format and the web app.
- A security policy, a code of conduct, issue and pull request templates, and `llms.txt`.
- CI checks every link and anchor in the Markdown files, and runs the documentation's shell examples against the end-to-end stack.

### Changed

- The minimum release age also holds back every package a version pulls in, not only the direct dependency. A fix released inside the wait stays out of the proposal until the wait ends.
- A `package.json` with an invalid package name is refused on the drop screen.
- Deleting a project through the API while one of its jobs is queued or running answers 409 instead of failing partway with a 500.

### Fixed

- The review shows the analysis warnings: a dependency the analysis could not check no longer reads as clean.
- The review warns when the proposals together leave a peer dependency unmet, which pnpm only reports as a warning.
- The review says when your selection departs from the proposal the analysis checked as a whole.
- The export checks a cached tarball against its sha512 before shipping it, and downloads it again when it no longer matches.
- A package with several integrity hashes is checked against the strongest one, whatever their order.
- A failed resolve shows pnpm's own reason on screen instead of `pnpm install: exit status 1`.
- The logo link and the settings panel's close button reach a 32 px target, as do the Technical detail and Show the log disclosures.
- The text on an error screen meets the WCAG AA contrast ratio in the light theme.
- The "Archive ready" badge and the major-version chip meet the WCAG AA contrast ratio in the light theme, and the review counts a single CVE as one CVE.

## [0.2.2] - 2026-09-23

### Changed

- The settings panel offers the target as one platform choice (Linux x64 or arm64, glibc or musl), checks the Node version as you type, and shows pnpm as read-only.
- The signature key shows as saved, with Replace and a confirmed Clear.
- Each limit shows its unit, its range and what it changes; Save and Discard appear only when something changed, and errors show under their field.

### Fixed

- The API refuses a minimum release age outside 1 to 90 days, a resolve parallelism outside 1 to 16 and a download parallelism outside 1 to 32.

## [0.2.1] - 2026-09-22

### Added

- `GET /api/projects/{id}/manifest` returns the package.json a session was started from, and the Drop step shows it even when the analysis failed.

### Changed

- Settings open in a side panel over the current screen, and hold the light, dark or system theme.
- The drop zone on the home screen spans the page, with a Choose a file button and the pinning rules inside it.
- Setup shows each tool's version and download size, each download running, then each tool ready, and waits for Continue.
- The drop preview lists every problem the server would refuse, such as a range, an alias or an overrides field, and keeps Analyse disabled until the file is fixed.
- Resuming a session that produced an archive opens its export.
- The whole interface loads as one bundle, so a click never needs the server to fetch a screen.

### Fixed

- Retrying a cancelled or failed export packed an empty archive that claimed every CVE fixed. The retry now sends the same selection as the review, and the API refuses an export with nothing to pack.
- A request that cannot reach sealift says so, instead of doing nothing.
- A session analysed by v0.1.0 opens again. Its review crashed, because the API answered null where it promises a list of CVE ids.
- An analysis that v0.1.0 stopped says at which step, and points at its log, instead of showing an empty cause.
- A cancelled analysis or export reads as stopped by the user, not as a failure.
- The step bar keeps a failed or running step as such on every screen, and marks Review done only once an export exists.
- A screen that fails explains what happened and offers to try again, instead of "Something went wrong!". An unknown session says so at once.
- Update Trivy and Update database show that they are running, then report the version installed, the new database date, or that nothing needed updating. An unreachable GitHub is named as such.
- Settings refuse a Node or pnpm version that is not exact, and name the field.
- A manifest with no dependency is refused before it runs.
- A pick with more CVEs reads "Adds 5 CVEs" instead of "Fixes -5 CVEs".
- Export steps read in words, with a running state and a percentage.
- Focus returns to what opened the settings panel or the duplicate dialog, and candidate versions form a radio group.

## [0.2.0] - 2026-09-22

### Added

- A setup screen on first run. It lists Trivy, its vulnerability database and the signature key, with their download sizes, and installs nothing until you press Install. When the latest Trivy release is younger than the minimum release age, it offers the newest release past that age, or the latest if you choose to install it anyway.
- A step bar for each session: drop, analyse, review, export. You can open any finished step again.
- Duplicate detection: dropping a package.json that an earlier session already used offers to resume that session or start a new one.
- The cause of a failed step, on screen and after a reload, with the next actions and the full log.
- The CVE ids behind each count: on screen for the current version of a dependency, and in the API for each candidate as well.
- The time left while candidate versions resolve.
- The release age of each proposed version, and a note on why sealift prefers the oldest version that fixes the most CVEs.

### Changed

- The interface guides you through one session at a time. The review opens on sealift's proposal in three groups: to decide, proposed, and nothing to do. Each dependency shows its key candidates, with the full list one click away.
- The export screen shows its progress while it runs, with a cancel button, and ends on the archive with its sha256, one download for the archive, and the reports grouped below it.
- The API refuses to create a project or queue an analysis while Trivy, its database or the signature key is missing, and names what is missing.
- Past sessions list newest first.
- sealift waits 14 days before proposing or installing a new release, up from 7. An install that already saved its settings keeps its own value.

### Fixed

- A failed or cancelled export stays listed with its cause. It used to disappear within seconds.
- A settings update with a missing field answers 400 instead of 500.
- The release image reports its own version in `summary.md`. It said `dev`.
- A finished analysis or export now updates its screen at once. It could wait up to two seconds for the next refresh, because the final event sometimes arrived without the job's id.

## [0.1.0] - 2026-09-21

### Added

- Analysis of an npm project: resolve its lockfile, scan it with Trivy, and list the CVEs it carries.
- Ranking of the newer versions of each dependency, with the signals behind each rank (a fix for a CVE, a deprecation, a lost provenance, a major jump, among others) and the best candidate highlighted.
- Export that resolves the project against the chosen versions, downloads the packages, and packs them into a reproducible archive, carrying the signature key, alongside a CVE report and a version report.
- Web interface to create a project, queue an analysis, choose versions, queue an export, and download the result.
- Docker image with the web interface built in and Trivy and pnpm installed, ready to run on the connected side and produce archives an air-gapped registry can import.

[Unreleased]: https://github.com/MorganKryze/sealift/compare/v0.14.0...HEAD
[0.14.0]: https://github.com/MorganKryze/sealift/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/MorganKryze/sealift/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/MorganKryze/sealift/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/MorganKryze/sealift/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/MorganKryze/sealift/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/MorganKryze/sealift/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/MorganKryze/sealift/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/MorganKryze/sealift/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/MorganKryze/sealift/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/MorganKryze/sealift/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/MorganKryze/sealift/compare/v0.4.0...v0.6.0
[0.4.0]: https://github.com/MorganKryze/sealift/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/MorganKryze/sealift/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/MorganKryze/sealift/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/MorganKryze/sealift/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/MorganKryze/sealift/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/MorganKryze/sealift/releases/tag/v0.1.0
