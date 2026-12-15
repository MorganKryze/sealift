# API

This page lists every route of the HTTP API, what it is for, and how it fails, then describes the event stream. [`api/openapi.yaml`](../../api/openapi.yaml) is the contract; the Go server interface and the TypeScript types are generated from it with `just generate`.

Every route lives under `/api`, except `/healthz` and `/livez`. Request and response bodies are JSON unless stated.

Every answer of the server carries `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`. API and health answers, errors included, carry `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. The interface's files carry `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, the import service's policy. The page, at `/` and at every address of the interface, adds `'nonce-<n>'` to `style-src`: 16 random bytes in base64, drawn for each answer and named in the page's `csp-nonce` meta. The page is sent with `Cache-Control: no-store`. The logo route sends its own policy ([Instance](#instance)).

## Errors

A failure answers with a problem body ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)):

```json
{"detail":"not found","status":404,"title":"get project","type":"about:blank"}
```

`title` names the operation, `detail` the cause. A validation failure adds `errors`, one entry per problem with `field`, `reason`, and `name` and `value` when they apply. For a requirements file, `field` is the file name, `line` the line number and `value` the line; `line` is absent for a problem with the whole file. `type` is `about:blank`, except `tools-missing`, which adds `missing`.

| Status | When |
| --- | --- |
| 400 | An invalid body: a manifest or a requirements file sealift refuses, a selection it did not resolve, an empty export, an export whose reasons fall short, a target or limit out of range |
| 404 | An unknown project, analysis or export; a path under `/api` that no route serves (`/api` redirects to `/api/`, which answers 404). On a server with no package index, a pip project's export answers its 409 first and `review-check` its refusal, even for an unknown analysis. |
| 405 | A method the route does not serve; the `Allow` header lists the methods it serves |
| 409 | A tool the job needs is still being prepared or missing (`tools-missing`); the analysis is not done; the project has a job queued or running; an npm export of an analysis that read signals, once its project targets another platform |
| 410 | A route a past release served; [Removed routes](#removed-routes) names what replaces it |
| 500 | Anything else; the server log has the cause |

## Health

`GET /healthz` is the readiness check. It answers 503 until every item the start prepares is ready, with the names of the others, and 200 after:

```json
{"status":"preparing","missing":["trivy-db","uv"]}
```

The body names the items only; their causes are in [`GET /api/instance`](#instance). `GET /livez` is the liveness check: 200 with `{"status":"ok"}` while the server runs, whatever the preparation's state. [Deployment](../deployment.md#readiness) says which probe uses which.

<!-- run -->
<!-- expect: {"status":"ok"} -->
```sh
curl -s http://localhost:8080/healthz
```

## Projects

A project is a session: one `package.json` and its history, or the requirements files of a pip project and theirs. `ecosystem` says which, `npm` or `pip`. An npm project carries `target`, a pip project `pipTarget`.

| Route | Purpose |
| --- | --- |
| `GET /api/projects` | List projects, each with its last analysis and export. `?manifestSha256=` keeps those created from that exact file, which is how the interface finds a duplicate. |
| `POST /api/projects` | Create a project from a `multipart/form-data` upload, field `manifest`, optional `name`, and queue its analysis. 201 with the project. 400 when the manifest is refused, 409 when the tools are not ready. With the field `ecosystem` set to `pip`, it creates a [pip project](#pip-projects). |
| `GET /api/projects/{projectId}` | The project, its target, its analyses and its exports. |
| `DELETE /api/projects/{projectId}` | Delete the project directory and everything in it. 204, or 409 while one of its jobs is queued or running. |
| `PUT /api/projects/{projectId}/target` | Change an npm project's target platform and toolchain. 400 for a pip project, whose target is set at creation apart from its Python. An analysis reads signals and asks OSV only of the builds its own platform installs, so once the platform changes, the export of an earlier analysis that read signals answers 409 and names both platforms: analyse again. A Node or pnpm change alone keeps earlier analyses exportable. |
| `PUT /api/projects/{projectId}/pip-target` | Change the Python of a pip project's target. The body is `{"python": "3.11.5", "current": "3.11.2"}`: the new Python, checked as the creation's `pipTarget.python` is, and the one the client read. The platform and uv's version stay. 400 for an npm project, a bad version or no `current`; 409 naming the job while one of the project's jobs is queued or running, and 409 naming the stored Python when `current` no longer matches it. A request whose `python` already names the stored Python changes nothing and answers 200, so the same change can be sent again. |
| `GET /api/projects/{projectId}/manifest` | The `package.json` the project was created from, byte for byte. |

<!-- run -->
<!-- expect: "id" -->
```sh
curl -s http://localhost:8080/api/projects
```

### pip projects

A pip project holds one or more requirements files, resolved together for one target. `POST /api/projects` creates one from these parts:

| Part | Content |
| --- | --- |
| `ecosystem` | `pip`. An absent field means `npm`, and any other value is refused. |
| `name` | Required. |
| `requirements` | One part per file, 1 to 32 files. The part's filename is the file name: a letter or digit, then letters, digits, `.`, `_` or `-`, 128 characters at most, with no two dots in a row and unique ignoring case. |
| `pipTarget` | Optional. The target as JSON, at most 4 KiB, unknown fields refused. Absent, the default applies: `{"python":"3.11.2","os":"linux","cpu":"x86_64","glibc":"2.28","uvVer":"0.13.7"}`. |

A target names Python as `3.<minor>.<patch>`, `os` `linux`, `cpu` `x86_64`, `glibc` from `2.17` to `2.40`, and the uv release that resolves it. A request holds at most 40 parts. A requirements file above 1 MiB is refused, never cut.

sealift reads every file before it stores anything. Each file pins exact versions with `==` and may include another file of the project with `-r` or `-c`. A pin may carry `--hash=sha256:` options. Any other option, a range, a URL or a local path is refused. A refusal answers 400 with one `errors` entry per refused line, the first 100 of them, and creates nothing. The same package pinned at two versions in two files is refused too, and the refusal names both files.

The project is created with its first analysis queued, as for npm.

## Analyses

| Route | Purpose |
| --- | --- |
| `POST /api/projects/{projectId}/analyses` | Queue a new analysis of the project. 202 with the queued analysis. 409 when the tools are not ready. |
| `GET /api/projects/{projectId}/analyses/{analysisId}` | The analysis: state, steps, failure, and once done its result, with each dependency, its vector, its candidates and `best`. |
| `DELETE /api/projects/{projectId}/analyses/{analysisId}` | Delete the analysis. |
| `GET /api/projects/{projectId}/analyses/{analysisId}/log` | The full log, as `text/plain`. |
| `POST /api/projects/{projectId}/analyses/{analysisId}/cancel` | Cancel the analysis, running or queued. |
| `POST /api/adds` | Queue the analysis of packages, each named at an exact version, added alone or to a project: `{"ecosystem":"npm","project":"shop-acd256","packages":[{"name":"zod","version":"3.23.8"}]}`. With no `project`, it creates a project named after the packages. With one, the add starts from the project's latest crossing and changes none of its stored files, and an npm add's `moves` lists the project's dependencies it moves. 201 with the project and the queued analysis. 400 for a name or version that breaks the ecosystem's rules, more than 50 packages, a package the project already holds, or an ecosystem other than the project's; 404 for an unknown project; 409 while one of the project's jobs is queued or running, or when the tools are not ready. |
| `POST /api/lookups` | Look up one package in the npm registry or the package index: `{"ecosystem":"pip","name":"rich","version":"13.9.4"}`, `version` optional, and `project` names the project the package would join. 200 with the version the instance would take and its facts. A name or version that breaks the ecosystem's rules answers 200 with the state `malformed` and the rule, before any request, and so does a package the named project already holds. A lookup runs outside the job queue and stops after 45 seconds; a source that does not answer gives `not-available`. 400 for an unknown ecosystem; 404 for an unknown project. |

A done npm analysis carries `result`. Beside each dependency's `current`, `vector`, `cves`, `candidates` and `best`, it holds what the review and the reasons need:

| Field | Content |
| --- | --- |
| `candidates[].leavesLine` | Whether the candidate leaves the line of the current version, the range npm's caret gives it. The server sets it when it reads the analysis, so every analysis has it. |
| `best` | The proposal, inside the line unless the policy sets `review.proposeOtherMajors`. Absent when no candidate improves on the current version. |
| `jump` | The first unblocked candidate outside the line, in the order a proposal is taken. Absent when there is none. |
| `family` | The name of the family the dependency's jump belongs to, such as `react 19`. Absent when the jump moves alone. |
| `cves[].package` | The package and version Trivy found the CVE in, as `name@version`. |
| `cves[].fixedIn` | The versions Trivy names as fixing it, as Trivy prints them, such as `4.19.2, 5.0.0`. Empty when none is known. |
| `families` | On `result`: each group of dependencies whose jumps must move together, with `name` and `members`, sorted by name. |
| `advisories` | On `result`: what each CVE id of a `cves` list does, by id. `title` is Trivy's title, at most 200 characters. `summary` is the first paragraph of Trivy's description, at most 500 characters, cut after its last whole sentence. `published` is the publication date, in RFC 3339, UTC. A field is absent when the report does not give it. |

The text of `advisories` comes from the Trivy report. sealift cleans it of control characters, URL credentials and data-directory paths, and stores it as plain text. A client shows it as text, never as HTML or Markdown.

An analysis written by sealift 0.7.0 has no `jump`, `family`, `families` or `advisories`, and its CVEs have no `package` or `fixedIn`: an export counts each of them as a CVE without fix. [How sealift chooses](../how-sealift-chooses.md#the-current-line) explains the line, the jump and families.

The states are `queued`, `running`, `done`, `failed`, `cancelled` and `interrupted`. A failed analysis carries `failure` with the step id and the message:

```json
{"message":"resolve project: pnpm install: ERR_PNPM_NO_MATCHING_VERSION No matching version found for left-pad@99.0.0: exit status 1","step":"resolve-project"}
```

An `interrupted` analysis carries `neverStarted: true` when a restart found it still waiting in the queue, so no step ran. It keeps its request, and `POST /api/projects/{projectId}/analyses?retry=<analysisId>` queues it again from it, an add's packages and moves included. The field is absent otherwise, and from every analysis recorded by sealift 0.10.0 or earlier.

### A dependency the registry does not hold

When pnpm stops at `resolve-project` on a version or a package the registry does not hold, sealift asks the deployment's registry about every dependency the project's set names. `failure.missing` then lists each one the registry's own answer confirms missing:

```json
{"message":"resolve project: pnpm install: exit status 1","step":"resolve-project","missing":{"dependencies":[{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}],"count":1,"direct":12,"offered":true}}
```

Each entry carries `name`, `version`, `registry` (the host and port asked, never its credentials), `unknown` when the registry knows no package of that name, and `direct` when the project's set names it. `dependencies` lists at most 50, sorted by name; `count` counts every one, and `direct` the dependencies the set names, those the analysis left out included. When the registry holds every dependency the set names, the entry is the package pnpm names, with `direct` false and `askedBy`, the package that asked for it, when pnpm names one. `missing` is absent when the registry read fails or does not answer within 2 minutes, and from an analysis written before sealift recorded it.

`offered` is true for 1 to 10 dependencies, each named by the set, and with those the analysis left out still at most 10 and fewer than half of the set, on an analysis that is not an add. The client may then queue the same project without them:

```
POST /api/projects/{projectId}/analyses?retry={analysisId}
{"without":["xlsx"]}
```

The server takes each name only from the retried analysis's offered record, or from the list it left out itself, and copies the facts from that record. It answers 400 with the cause for any other name, more than 10, a list of half the set or more, a version the set no longer pins, a retried add, or a body without `retry`, and 409 while one of the project's jobs is queued or running. A plain retry leaves out what the retried analysis left out; a new analysis without `retry` leaves out nothing. The project's stored files never change. An analysis still queued when the server restarts is dropped with the list it was to leave out; the analysis it retried stays, so the request can be sent again.

A done analysis that left dependencies out lists them in `result.without`, in the same shape. The export asks one `missing` reason for each, and asks the registry again before it signs.

A done npm update offers Pin for each hidden package with a signal, in `result.pinOffers`, keyed by `name@version`. An offer holds `version`, the newest version by an account that published the earlier versions, which every range asking for the package accepts and the minimum release age allows; `held`, the version the project held, absent when it held none; `cves`, the held version's CVEs whose fix lies above `version`; or `cause`, why no version fits. `pinOffers` is absent when there is no offer, and from an analysis written before sealift could pin. The client may queue the project again with pins in place of `without`:

```
POST /api/projects/{projectId}/analyses?retry={analysisId}
{"pins":[{"name":"xlsx","version":"0.20.2","reason":"Held to the version before the new publisher."}]}
```

The server takes each pin only as the retried analysis offers it, and keeps the pins the retried analysis held, at most 20 together. A pin's `reason` follows the reason rule of the export below. The server answers 400 with the cause for a body that names both `without` and `pins`, a body without `retry`, a pip project, a retried add, a name the project names itself, a direct dependency, a name pinned twice, a name or version npm refuses, a version the retried analysis does not offer, more than 20 pins, or files that changed since the retried analysis; and 409 while one of the project's jobs is queued or running. Every resolve of the new analysis holds each pin, and the analysis fails when a lockfile holds another version, or when a pin no longer holds for its trees, with `start an update`. A done analysis lists its pins in `result.pins`: `name`, `from`, the version the offering analysis resolved, `to`, the version held, `path` and `reason`, sorted by name, absent when it pinned none. The export asks one `pin` reason for each pin, whatever the selection, and signs it in the review's `pins`.

An add's analysis carries `add`, what it takes: `alone`, true with no project before it, `packages` and `moves`, the project's dependencies moved to a peer version. Once done, its `result.add` holds `packages`, each one the add brings with its `cves`, `published`, `publisher` and `via` for a hidden one; `peers`, each conflict no accepted release resolves, with `dependency`, `peer`, `range`, `projectVersion`, and `accepting`, the newest release that accepts the project's version, when one does; and `unchanged`, the count of packages it leaves as they were. An update has neither field.

A lookup answers `state` (`found`, `unknown`, `too-new`, `malformed`, `not-available` or `refused`), `version`, `accepted`, `majors`, `published`, `publisher`, `licence` and, once pnpm or uv and the CVE database are ready, `tree`: the `total` it pulls in, its `cves`, the `hidden` packages the project does not hold, the `missing` peers and the `peers` in conflict, and the `cveDatabase` date.

A lookup also answers `signals`, the signals read on the version taken in the shape an analysis records ([Supply-chain signals](#supply-chain-signals)), and `checkedAt`, the UTC instant OSV and the registry were read. Both are absent when a source did not answer or left a fact unread, and `signals` is absent for a refused version. The state `refused` comes with `refused`. Its `kind` is `malicious`, with `entries`, at most 3 OSV entries naming the version, or `no-wheel`, with the target's `python` and `platform`. A `no-wheel` refusal adds `alternative` when the index holds a `<name>-binary` package at that version with a wheel for the target.

Both contracts, `api/openapi.yaml` and `api/import.yaml`, stay at version `1`: adds changed them only by addition, so the 0.8.0 web and clients keep working.

An analysis that fails before its first step, for example when sealift cannot open its log, names the step `prepare`.

### pip analyses

A pip analysis runs these steps:

| Step | What it does |
| --- | --- |
| `validate` | Reads the project's files again and copies them into the analysis. |
| `prepare-tools` | Installs the target's uv from the package index, held to the minimum release age, and refreshes the Trivy database. |
| `check-pins` | Reads the index page of every requirement the target installs, and records each one with no wheel the target can install, or none its `--hash` options list, in `blocking`, and each one not on the index as kind `missing`. `resolve` gives uv its line as a constraint, which keeps its version without requiring it, and it joins the set at that version, without a wheel. |
| `resolve` | Resolves every file together with uv, at the target's exact Python version and platform, with `--no-build`, and writes `project/requirements.lock`. The files' pins keep their versions; every other package is held to the minimum release age. |
| `choose-wheels` | Records, for every package of the set, the wheel the target's installer prefers, with the index's sha256 and upload time. A package with none stays in the set without a wheel and joins `blocking`. It reads index pages only and downloads no file. For a package no file pins, it chooses among the files uploaded before the minimum release age, as uv does. A wheel added later to an older release, or a file with no upload date, is never recorded. |
| `scan` | Scans the set and each version the previous crossing held for known CVEs, in one Trivy run. |
| `read-signals` | Reads the supply-chain signals of each package with a wheel that the previous crossing did not hold at that version, and asks OSV about every package of the set. A page or OSV that does not answer stops the step with the cause. |

A done pip analysis carries `pipResult` in place of `result`, and `uvVersion` in place of `pnpmVersion`:

| Field | Content |
| --- | --- |
| `target` | The target the set was resolved for. |
| `files` | The requirements files the set comes from. |
| `packages` | Every package of the set, sorted by name: `name`, normalized, `declared`, the spelling the first file that pins it writes when it differs from `name`, `version`, `files` (the files that pin it, empty for a package no file pins), `pinnedAt` (each `file` and `line` that pins it), `wheel` (`file`, `url`, `sha256`, `size`, and `uploadedAt` in UTC when the index gives one), `cves` (`id`, `severity`, `fixedVersions`, `title`), `yanked` (`reason`, empty when the index gives none) for a release the index has yanked, and `previous` (`version`, `cves` and `majorJump`) for a package the previous crossing held. `cves[].title` stays beside `advisories`. |
| `advisories` | The same table as an npm analysis's `advisories`, by CVE id, for every id a package's `cves` names. An analysis written by sealift 0.7.0 has none. |
| `blocking` | Each package with no wheel the target can install: `name`, `version`, `kind`, `detail` and `pinnedAt`. `kind` is `source-only`, `other-platforms`, `no-files`, `hash-mismatch` or `missing`. `no-files` is a version the index lists with no file. `missing` is a pin whose project the index does not know, or whose version the index names in no file and, from api-version 1.1, not in its versions list; it adds `registry`, the index's host. An analysis written before sealift told them apart says `no-files` for both. For a package no file pins, the kind counts only the files uploaded before the minimum release age, and `detail` says so. |
| `missing` | The pins of kind `missing`, in the shape of an npm `failure.missing`, with `offered` under the same bounds. A request with `without` takes them as it takes an npm analysis's. Absent when there are none. |
| `without` | The pins this analysis left out, in the same shape. uv and the index never read them. The export asks one `missing` reason for each, and asks the index again before it signs. Absent when it left none out. |
| `previous` | The previous crossing: `projectId`, `projectName`, `exportId`, `analysisId` and `sealedAt`. It is the latest done export, created before the analysis started, of a pip project with the same name, trimmed and compared without case, this project included. |
| `removed` | Each package of the previous crossing that the set no longer holds: `name`, `version` and `cves`. |
| `warnings` | A pin uploaded within the minimum release age, a database that could not be refreshed, findings Trivy reported for packages outside the set, and a previous crossing that could not be read. |

A done pip analysis may carry a non-empty `blocking`: each package in it stays in `packages` without a `wheel`, and the export refuses the set. An analysis fails on a package with no wheel only when uv itself names it, at `resolve`, since uv then gives no set. A blocked pin that another package needs fails `resolve` too. uv gets its line as a constraint, keeps its version and stops on it. A resolution that still brings it back at another version fails with the cause "1 package has no wheel the target can install and another package needs it", followed by the package, the files that pin it and why it has no wheel. A pip analysis that fails after finding a package with no wheel still carries `pipResult`: `blocking` lists every such package, and `packages` is empty. With no previous crossing, `previous` and `removed` are absent. An analysis written by sealift 0.7.0 has no `pinnedAt`, `yanked`, `uploadedAt`, `previous` or `removed`, and names a yanked release in `warnings`.

uv stops at the first package with no usable wheel, so such a package that no file pins shows alone. A second one behind it shows at the next analysis.

When uv stops on a package no file pins because the index does not hold it ("there is no version of", "was not found in the package registry" in uv 0.13's words), `failure.missing` names it with the version asked, `direct` false and no offer.

A done pip analysis is exported as a whole: see [pip exports](#pip-exports).

### Supply-chain signals

A done npm update or add carries three more fields in `result`, and a done pip analysis the same three in `pipResult`:

| Field | Content |
| --- | --- |
| `signals` | Each entering package with a signal, worst first: `name`, `version`, `direct`, `path` (from a direct dependency to its parent), `published`, `dates` (earlier versions' UTC days), `notRead` and `signals`. Each signal has `kind` (`new-publisher`, `provenance-gone`, `look-alike`, `new-package` or `install-script`), `seen` (UTC day), `source` (`kind`, `host`, `list`, `project`, `crossing`) and `facts`, the kind's raw facts. Absent when none was found or the signals were not read. |
| `malicious` | The OSV malicious-packages entries that name a version a tree holds, the project's own included: `name`, `version`, `id`, `published`, `modified`, `summary` and `held`, true when the project already held the version (npm's own tree, pip's last sealed crossing). Withdrawn entries are left out. |
| `signalsChecked` | When and against what the signals were read: `day`, `registry`, `osv`, `lists` and `count`, the signalled packages found past the ones `signals` keeps (at most 10,000 within 16 MiB). `count` is absent when `signals` holds them all. |

Each kind sets its own `facts`, and leaves the others absent:

| Kind | `facts` |
| --- | --- |
| `new-publisher` | npm: `publisher`, `published`, `earlier`, the newest 20 runs of earlier versions by one publisher (`from`, `to`, `count`, `firstDate`, `lastDate`, `publisher`, `repository`, `workflow`), and `earlierCount`, the number of runs. pip: `roles` and `recorded`. |
| `provenance-gone` | `attested`, `repository` and `before`, the earlier version's attestation: `version`, `published`, `repository`, `workflow`, `ref`, `builtBy`, `statement` (the sha256 of its statement) and `logIndex`. |
| `look-alike` | `like`, the name it resembles, with `rule` when the names match once `-`, `.` and `_` are ignored, or `edits`, the distance between them. A popular name adds its `rank` on npm's list, or its `downloads` over `period` on PyPI's. |
| `new-package` | `created`, the first version's date, and `versions`, the number published. |
| `install-script` | `script`, its `command` cut to 200 characters, and `previous`, the version compared. |

A signal's `notRead` names the facts it could not read, such as the earlier version's attestation. A pip package's `notRead` lists `roles` when the index served none, and `roles: no earlier record` when the last sealed crossing held it at another version and recorded no roles to compare with.

A pip package also carries `roles`, the accounts with a role on its project (`role`, `user`). A package the last sealed crossing held at its version, or whose roles the index did not serve, carries the roles that crossing recorded. Only a package held at its version is sure to carry them: `signals` keeps a bounded number of entries, so the one that lists `roles` under `notRead` may be left out. A pip New publisher's `facts.recorded` names them, and `facts.notRead` says when this analysis read none. An analysis written before sealift read signals has none of these fields.

## Exports

| Route | Purpose |
| --- | --- |
| `POST /api/projects/{projectId}/analyses/{analysisId}/exports` | Queue an export. The body maps each dependency to the versions to include: `{"selection":{"express":["4.20.0"]}}`. `includeProject: true` also packs the current project's own packages; the interface leaves it false. `reasons` carries the reasons the selection needs, below. 400 for a version the analysis did not resolve, an export that packs nothing, `includeProject: true` on an npm add's export, or reasons that fall short; 409 when the analysis is not done, when `includeProject` is true and the analysis has no readable scan of the project's lockfile (`project.trivy.json`) or its lockfile is too large to walk, when a tool the export needs is not ready (`tools-missing`), or for a pip export on a server with no package index. |
| `POST /api/projects/{projectId}/analyses/{analysisId}/review-check` | What the export would say of the same body, without queueing or writing anything, below. 409 `tools-missing` while a tool the export needs is not ready, as the export answers. |
| `POST /api/projects/{projectId}/analyses/{analysisId}/selections` | Resolve the set a pip Review's choices make, as [Chosen pip sets](#chosen-pip-sets) says. 202 with the set's record while it resolves, 200 once it is kept or when nothing is left to resolve. A kept set that resolved comes with its packages, as the `GET` below answers them. |
| `GET /api/projects/{projectId}/analyses/{analysisId}/selections/{key}` | A chosen set's record and, once it resolved, its packages. |
| `GET /api/projects/{projectId}/exports/{exportId}` | The export: state, steps, failure, and once done its files. |
| `DELETE /api/projects/{projectId}/exports/{exportId}` | Delete the export and its files. |
| `POST /api/projects/{projectId}/exports/{exportId}/cancel` | Cancel the export, running or queued. |
| `GET /api/projects/{projectId}/exports/{exportId}/files/{name}` | Download one file of a finished export: the archive, `manifest.json`, `manifest.json.sig` or a report. |

A dependency left out of the selection, or given an empty list, stays at its current version.

### Reasons

An npm export that takes a version outside its dependency's line, or whose archive holds a version with a CVE that no version fixes, sends a reason for each in `reasons`:

```json
{
  "selection": {"express": ["5.1.0"], "html-minifier": []},
  "reasons": [
    {"kind": "major-jump", "dependencies": ["express"], "text": "Our routes moved to express 5 in the last release."},
    {"kind": "cve-without-fix", "dependencies": ["html-minifier"], "text": "It minifies our own templates only, at build time."}
  ]
}
```

| Field | Content |
| --- | --- |
| `kind` | `major-jump` for a jump out of the line, `cve-without-fix` for CVEs that no version fixes, `peer-mismatch` for a package an add brings that does not accept the project's version of its peer, `missing` for a dependency the analysis left out because the registry did not hold it, `signal` for a shipped package with a supply-chain signal |
| `dependencies` | The dependencies the reason covers, by name, at least one. A family needs one `major-jump` reason naming its members. A `cve-without-fix` reason covers every such CVE of the dependencies it names. A `signal` reason names packages as `name@version`: one package, or every package of a need's `group`. |
| `text` | 1 to 300 characters once trimmed, on one line, with no control, line-separating, bidirectional or other format character; at most 1,200 characters before trimming. The manifest signs the trimmed text. |

The versions the archive holds count for CVEs: each selected version, and the current one when `includeProject` is true. A dependency the selection leaves out keeps its current version on the air-gapped side, so its CVEs without fix need a reason too, and the policy never refuses them. A CVE with no `fixedIn` counts as one without fix.

The server checks the reasons after the selection, whatever the client sends. A shortfall answers 400 with the title `invalid export reasons` and one problem per shortfall in `detail`, joined by `; `. A problem names dependencies, versions and CVE ids, and a reason by its position and kind, never by its text:

| Problem | When |
| --- | --- |
| `express 4.17.1 to 5.1.0 leaves major 4 and needs a reason` | A selected version leaves its line and no `major-jump` reason names its dependency. Below 1.0.0 it reads `leaves line 0.18`. |
| `html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and needs a reason` | A held version keeps a CVE without fix and no `cve-without-fix` reason names its dependency |
| `review.majorJump is refuse: react 18.3.1 to 19.2.0 cannot cross` | The policy refuses jumps, whatever the reasons |
| `review.cveWithoutFix is refuse: html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and cannot cross` | The policy refuses CVEs without fix in a version the archive holds |
| `reason 2 (major-jump) covers nothing the selection takes` | The reason names no dependency that needs one of its kind, or only ones an earlier reason covers |
| `reason 1 (cve-without-fix): the reason is empty` | The text breaks the reason rule; the problem names the rule, such as `is longer than 300 characters` |
| `reason 3 (major-jump) names a dependency the analysis does not hold` | A name the analysis does not list |
| `reason 2 (major-jump) names no dependency` | The reason's `dependencies` is empty |
| `drei 10.0.0 does not accept react 18.3.1 as its peer and needs a reason` | An add brings a package whose peer range excludes the project's version and no `peer-mismatch` reason names the package |
| `review.peerMismatch is refuse: drei 10.0.0 does not accept react 18.3.1` | The policy refuses peer conflicts, whatever the reasons. With no release that accepts the project's version it reads `no drei release accepts react 18.3.1`. |
| `reason 2 (peer-mismatch) names 2 packages, and a peer-mismatch reason covers one` | A `peer-mismatch` reason names more than one package |
| `xlsx 0.20.3 is not on registry.npmjs.org and needs a reason` | The analysis left the dependency out and no `missing` reason names it |
| `left-pad 1.3.1 has Install script, and needs a reason` | The archive ships a package with a signal and no `signal` reason names it. A package kept at the version the project already ships asks nothing. |
| `2 packages of @corp with New publisher mallory need one reason` | Two or more packages of one npm scope whose only signal is New publisher, naming one account, form a group; one reason names them all. A package with another signal asks on its own. |
| `xlsx held at 0.20.2 in place of 0.20.3 needs a reason` | The analysis pinned a hidden dependency and no `pin` reason names it |
| `reason 2 (pin) names 2 dependencies, and a pin reason covers one` | A `pin` reason names more than one dependency |
| `OSV malicious packages lists evil 1.0.0 as MAL-2026-1: select versions whose trees do not hold it` | The archive ships a version OSV lists as malicious. No reason and no policy key lifts it. When the project's own tree ships and holds it, the cause reads `, and the project's own tree holds it: replace package.json and analyse again`; a pip export reads `change its pin and analyse again`. |
| `the analysis kept 10000 of 10042 signalled packages, and no reason can cover the rest: split the project and analyse each part` | The analysis counted signalled packages past the ones it keeps. A reason cannot name a package the analysis did not keep, so the export is refused whatever it selects. |
| `reason 3 (signal) covers nothing the selection ships` | The reason's `name@version` set matches no need |
| `reason 2 (signal) repeats the reason for left-pad 1.3.1` | An earlier reason covers the same need |
| `reason 5 (signal) names no package` | The reason's `dependencies` is empty |
| `reason 1 has an unknown kind` | `kind` is none of `major-jump`, `cve-without-fix`, `peer-mismatch`, `missing`, `signal` and `pin` |

<!-- illustrative -->
```json
{"detail":"express 4.17.1 to 5.1.0 leaves major 4 and needs a reason; reason 2 (major-jump) covers nothing the selection takes","status":400,"title":"invalid export reasons","type":"about:blank"}
```

A done export signs the reasons into the `review` of `manifest.json`. [Archive format](archive-format.md#the-review) describes it.

### Checking a request before the export

`review-check` takes the export's body and runs the export's own checks on it. Its answer holds `ready`, true when the export would take the body as it stands; `needs`, each reason the request asks, with its `kind`, its `dependencies`, the `version` that asks and `covered` once a given reason answers it, plus `from` for a major jump, `cves` for CVEs no version fixes, and `peer` and `peerVersion` for a peer conflict, and `group` (`<scope> <account>`, with an empty `version`) for a signal group, and `set-not-resolved` for a pip selection whose chosen set is not resolved, naming its moved pins with an empty `version`, which no reason covers; `refusals`, each refusal under a `refuse` rule, an OSV malicious entry, or signals the analysis did not keep; `reasonProblems`, each given reason the export finds wrong; and `signed`, what the seal would sign: `added` with each hidden package's `via`, `moves` with `jump` true across a major, and `peers`. Each list stops at 10,000 entries. A body the export would refuse before it reads the reasons, such as an unknown version or an analysis not done, answers 200 with the export's detail as the one refusal. An unknown project or analysis answers 404, except for a pip project on a server with no package index, which answers the refusal `this server is not set up to export pip projects` first. While the instance prepares its tools, it answers 409 `tools-missing` with `missing`, as the export does, and reads no analysis. The add's Review sends exactly the reasons `needs` lists.

### pip exports

A pip export carries exactly one set the analysis or its Review resolved, each package with the wheel recorded for it. Its selection maps each pin that moves to one version: `{"selection":{"zipp":["3.19.2"]},"reasons":[...]}`. An empty selection, or one that names each pin at its pinned version, ships the pins as written, as before. A selection equal to the proposal ships the proposed set. Any other ships the kept chosen set of that selection, which the Review resolved through `selections`. The export reads no index page and resolves nothing for the set it ships, so the same selection of the same analysis, sealed again with the same reasons, gives the same sha256. The server checks the request against the stored analysis and the policy of its start, in this order, and a refused request creates no export:

1. 409 when the server has no package index, with the detail `this server is not set up to export pip projects`. The server reads neither the analysis nor the reasons first.
2. 409 when the analysis is not done.
3. 400 when the selection maps to no set of the analysis: a package that is not a ranked pin, a version that is neither its pinned version nor one of its candidates, a blocked candidate, or more than one version for a pin. The detail gives the reason, such as `zipp 9.9.9 is neither its pinned version 3.19.0 nor one of its candidates`.
4. 409 when the chosen set is not resolved, naming its pins and its state: `is resolving`, `does not resolve` with uv's cause, `was interrupted`, or `was never resolved`.
5. 409 when the set lists no package.
6. 409 when a package has no recorded wheel, or `blocking` names it. The detail counts and names them, such as `1 package has no wheel for the target, so the set cannot cross: <name> <version>`.
7. 409 when a refuse rule applies, whatever the reasons.
8. 400 when the reasons fall short, as [Reasons of a pip export](#reasons-of-a-pip-export) lists.

A queued pip export runs these steps:

| Step | What it does |
| --- | --- |
| `package-list` | Checks the recorded set: every name, version, wheel file name, sha256 and size, within the bounds the import reads. |
| `download` | Downloads each wheel from the address the analysis recorded and checks it against the index's sha256. A wheel whose bytes differ fails the export at once, with no retry; a failed connection or a server error is tried up to three times. A wheel already in the cache is checked again and reused. |
| `archive` | Packs the wheels into `packages_pip.tar.gz`, hashing each again as it enters, then writes and signs `manifest.json`. The export never opens a wheel. |
| `reports` | Scans the exported set with Trivy and writes the four reports. |

A done pip export holds `packages_pip.tar.gz`, `manifest.json` (format version 3), `manifest.json.sig`, `report.trivy.json`, `report.cdx.json`, `findings.csv` and `summary.md`. [Archive format](archive-format.md#manifestjson-of-a-pip-export) describes the manifest. The same selection of the same analysis exported twice gives the same archive sha256.

#### Chosen pip sets

A Review that departs both from the proposal and from the pins as written sends its selection, `{"selection":{"zipp":"3.19.2"}}`, one version per moved pin. The server checks it against the analysis's ranked pins and candidates, refuses it with 400 and its cause otherwise, and resolves the whole set in the background, held to the analysis's target and release cut, against the server's package index. Its record has a `key`, the sha256 of the checked selection, and a `state`: `running`, `resolved`, `failed` with uv's `cause` and the `pins` it names, or `interrupted` when the server stopped during the resolve. The same selection asked again answers its kept record. A set that failed on a conflict stays failed; one that failed on another cause, such as the index not answering or the 5-minute limit, and an interrupted one, resolve again. An analysis keeps at most 50 sets, and the 51st answers 409. The proposal and the pins as written make no record.

Downloaded wheels stay in the shared cache `cache/wheels/`, named by their sha256, so a second export of the same set downloads nothing. In ephemeral mode, erasing a project empties `cache/wheels/` with the other shared caches.

#### Reasons of a pip export

A pip set asks one reason per package for each of four cases: `major-jump` for a pin whose shipped version leaves the line of the version the previous crossing held, else of the version its file pins, `cve-without-fix` for its CVEs that no version fixes or whose fix has no wheel for the target, `yanked` for a release its index yanked, and `missing` for a pin the analysis left out because the index did not hold it. A reason names one package in `dependencies`, compared in its normalized form, and its `text` follows the rule of [Reasons](#reasons). A package no file pins, pulled in by the resolution, asks no `major-jump` reason, even across its major. An analysis written before sealift ranked pip pins ships the pins as written, so with no previous crossing it asks no `major-jump` reason, and one written by sealift 0.7.0 asks no `yanked` reason either.

```json
{
  "selection": {},
  "reasons": [
    {"kind": "major-jump", "dependencies": ["django"], "text": "Our tests pass on Django 5."},
    {"kind": "yanked", "dependencies": ["idna"], "text": "Only the metadata was wrong."}
  ]
}
```

A shortfall answers 400 with the title `invalid export reasons` and one problem per shortfall in `detail`, joined by `; `. A problem names packages, versions and CVE ids, and a reason by its position and kind, never by its text:

| Problem | When |
| --- | --- |
| `<name> <from> to <to> is a major jump and needs a reason` | The package left the previous crossing's major and no `major-jump` reason names it |
| `<name> <version> keeps <ids>, which no version fixes, and needs a reason` | The package keeps a CVE without fix and no `cve-without-fix` reason names it |
| `<name> <version> is yanked on the index and needs a reason` | The index yanked the release and no `yanked` reason names it |
| `<name> <version> is not on <host> and needs a reason` | The analysis left the pin out and no `missing` reason names it |
| `reason 2 (yanked) covers nothing the set needs: <name> needs no such reason` | The package needs no reason of that kind |
| `reason 3 (major-jump) repeats the reason for <name>` | An earlier reason of the same kind names the package |
| `reason 1 (yanked) names a package the analysis does not hold` | A name the set does not list |
| `reason 1 (yanked) names no package` | The reason's `dependencies` is empty. Two names or more read `names 2 packages, and a pip reason covers one` |
| `reason 1 (cve-without-fix): the reason is empty` | The text breaks the reason rule |
| `reason 1 has an unknown kind` | `kind` is none of the four |

Under `refuse`, a rule answers 409 whatever the reasons. The detail follows `jobs: ` with one part per rule that applies, joined by `; `. Each part names up to 3 packages, then `and <n> more`:

| Rule | Part of the detail |
| --- | --- |
| `review.majorJump` | `review.majorJump is refuse: <name> <from> to <to> is a major jump and cannot cross` |
| `review.cveWithoutFix` | `review.cveWithoutFix is refuse: <name> <version> keeps <ids>, which no version fixes, and cannot cross` |
| `review.yanked` | `review.yanked is refuse: <name> <version> is yanked on the index and cannot cross` |

A done pip export signs the reasons into the `review` of `manifest.json`. [Archive format](archive-format.md#manifestjson-of-a-pip-export) describes it.

## Settings

| Route | Purpose |
| --- | --- |
| `GET /api/settings` | The npm target and the three limits in effect: the policy file's, else the values 0.7.0 saved, else the defaults. Read-only. |

[Settings](../settings.md#from-the-api) shows a real answer, and how each value is set.

## Instance

| Route | Purpose |
| --- | --- |
| `GET /api/instance` | How the instance was deployed and what it has prepared: `ready`, `preparing`, `warning`, `policy`, `brand`, `tools`, `signals`, `ephemeral` and `idleMinutes`. |
| `GET /api/instance/logo` | The logo the policy file names, as read at start, with its type. 404 when the policy names none. |

`preparing` lists the five items in order: `trivy`, `trivy-db`, `signing-key`, `pnpm` and `uv`. Each has a `state`, `preparing`, `ready` or `failed`, and a `version`: the pinned Trivy, the database's date, the public key's sha256, or the pnpm or uv version. A failed item adds `reason`, cut at 300 characters, and `nextTry`. `ready` is true once all five are ready. `warning` holds a database refresh that failed while an older database stays in use. `policy` holds both targets, the three limits and `review`, the review rules: `proposeOtherMajors`, `majorJump`, `cveWithoutFix`, `yanked` and `peerMismatch`, each `reason` or `refuse`. An instance older than adds has no `peerMismatch`. `review.newPackage` says when an entering package counts as new: its first version is younger than `days`, or it has fewer than `versions` published, and 0 turns that half off. `signals` says what the signals are read against: `lists`, each popular-name list in the binary with its `ecosystem`, `date`, `period` and `sha256`, and `osv`, the host OSV is asked at. An instance older than the signals has neither. `brand` holds the name, the side labels, the review word, `logo` (whether the logo route serves one), and `accent` and `contact` when the policy sets them. `tools` gives the Trivy version, the database's date and the pnpm and uv versions on the volume.

<!-- run -->
<!-- expect: "ready":true -->
```sh
curl -s http://localhost:8080/api/instance
```

```json
{"brand":{"logo":false,"name":"sealift","offline":"Offline","online":"Online","reviewWord":"PR"},"ephemeral":false,"policy":{"downloadParallelism":16,"minReleaseAgeDays":14,"pipTarget":{"cpu":"x86_64","glibc":"2.28","os":"linux","python":"3.11.2","uvVer":"0.13.7"},"resolveParallelism":4,"target":{"cpu":"x64","libc":"glibc","node":"22.17.1","os":"linux","pnpmVer":"10.34.5"}},"preparing":[{"name":"trivy","state":"ready","version":"0.76.2"},{"name":"trivy-db","state":"ready","version":"2026-11-24T07:08:30Z"},{"name":"signing-key","state":"ready","version":"<64 lowercase hex digits>"},{"name":"pnpm","state":"ready","version":"10.34.5"},{"name":"uv","state":"ready","version":"0.13.7"}],"ready":true,"tools":{"pnpm":["10.34.5"],"trivy":"0.76.2","trivyDbDate":"2026-11-24T07:08:30.89Z","uv":["0.13.7"]}}
```

The logo route answers with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox` and `X-Content-Type-Options: nosniff`, so a script in an SVG logo does not run when its address is opened directly.

### Removed routes

The routes that listed or installed tools, saved settings and regenerated the signing key are gone. The deployment now prepares the tools, sets the policy and regenerates the key, so no request can. Each answers 410 Gone with Problem Details whose `detail` names what replaces it. Paths are under `/api`:

| Removed | Use instead |
| --- | --- |
| `GET /tools` | `GET /instance`: `tools`, `preparing` and `ready` |
| `POST /tools/trivy/update` | the pinned Trivy, installed at start |
| `POST /tools/trivy/activate` | nothing: sealift runs the pinned Trivy only |
| `POST /tools/trivy/db/update` | the refresh at start and before each analysis |
| `POST /tools/uv/install` | the default pip target's uv, installed at start; another uv installs during the analysis that needs it |
| `PUT /settings` | the policy file, read at start |
| `POST /signing-key/regenerate` | `sealift signing-key regenerate`, run in the container or pod; `GET /signing-key` reports the key |

## Signing key

sealift generates an Ed25519 key pair on first start and keeps the private key in the data volume, in `private/signing-key.pem` (mode 0600, in a 0700 directory). The API returns the public half only: no route, answer, log line or error carries the private key.

| Route | Purpose |
| --- | --- |
| `GET /api/signing-key` | The public key and its fingerprint: `{"publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...", "publicKeySha256": "<64 lowercase hex digits>"}`. `publicKeySha256` is the sha256 of the key's DER SubjectPublicKeyInfo encoding. |

No route changes the key. `sealift signing-key regenerate`, run in the container or pod, replaces it, and the server reads the file again when it changes. [Deployment](../deployment.md#regenerate-the-key) describes the command. The server stops at start, naming the file, when `signing-key.pem` exists and cannot be read, is not a regular file, is not a PEM private key or is not Ed25519: it never replaces a key file by itself. A key damaged while the server runs turns `GET /healthz` to 503 with `signing-key` among the items not ready, and every export fails before its first download with a failed `prepare` step that carries the cause, so the screen shows it.

## Package index

A pip analysis whose target names a uv the start did not prepare installs it at `prepare-tools`, under the minimum release age. uv and the pip analyses read one package index, `https://pypi.org/simple/`. `SEALIFT_PIP_INDEX` replaces it, for tests and development only. The value must be an `https` URL, or `http` on `localhost`, `127.0.0.1` or `::1`, with no credentials, query or fragment. sealift refuses to start on any other value and names the variable.

## The event stream

`GET /api/jobs/current/events` is a `text/event-stream` of the running job. It first replays every `step` event of the job and its most recent other events, up to 128, then streams the live ones, and ends after the `end` event. With no job running, the connection stays open and nothing arrives until one starts.

Each message names its kind in `event:` and repeats it in the JSON:

```
event: step
data: {"kind":"step","job":"analysis-2","storeId":"20260923T122834Z","data":{"name":"resolve-project","state":"done","durationMs":240}}

event: progress
data: {"kind":"progress","job":"analysis-2","storeId":"20260923T122834Z","data":{"step":"resolve-candidates","done":1,"total":5,"estimatedRemainingMs":1236}}

event: candidate
data: {"kind":"candidate","job":"analysis-2","storeId":"20260923T122834Z","data":{"dependency":"lodash","version":"4.17.21","vector":[0,1,2,0,0],"signals":[]}}

event: end
data: {"kind":"end","job":"analysis-2","storeId":"20260923T122834Z","data":{"state":"done"}}
```

| Kind | Data |
| --- | --- |
| `step` | A step's id, its state and, once over, its duration |
| `progress` | Progress inside a step: `done` of `total`, and an estimate of the time left when there is one |
| `candidate` | A ranked candidate: dependency, version, vector, signal names |
| `log` | A line for the log |
| `end` | The job's final state |

`storeId` is the analysis or export id used in the routes above; match on it. `job` is the queue's own id, which does not survive a restart. [Architecture](architecture.md#requests-and-jobs) explains why both exist.

## The import service

`sealift import-server` serves a second contract, [`api/import.yaml`](../../api/import.yaml), with its own generated package, `internal/importer/service`. It shares no route, handler or type with the API above: the collection server mounts none of it, and the import service mounts none of the collection's. Both contracts are generated by `just generate`. The import contract keeps its version, `1`: every field and route since 0.7.0 is an addition, and a client written for 0.7.0 reads the answers as before.

The service answers `GET /healthz` without a token. Every route of the contract lives under `/api` and needs the access token in the header the settings name in `token.header`, `X-Access-Token` by default. No other header is read, `Authorization` included. Any other path answers 404.

| Route | Purpose |
| --- | --- |
| `GET /api/me` | The user the checked token stands for, whether the settings file has a `minio` section, the user's `bucket` and `folder`, and `publicKeySha256`, the sha256 of the public key every signature must verify with: `{"user":"alice","minioConfigured":true,"bucket":"user-alice","folder":"packages/npm/","publicKeySha256":"9f2c…"}`. The bucket and the folder are named whether or not the settings file has a `minio` section. |
| `GET /api/archives` | The archives in the user's MinIO folders, `packages/npm/` and `packages/pip/`. |
| `POST /api/imports` | Queue an import of one of those archives. |
| `GET /api/imports` | The user's imports, newest first. |
| `GET /api/imports/{importId}` | One import with its attempts. |
| `POST /api/imports/{importId}/retry` | Add an attempt to an import, for all its failed packages or some. |
| `POST /api/imports/{importId}/cancel` | Cancel the latest attempt of an import. |
| `GET /api/reports/{user}/{importId}` | The report of any user's import, read only. |
| `GET /api/audit` | Every user's imports created in a time range, read only. |

The service checks each token against the keys of the realm named in the settings file before it acts for anyone. The user is the token's `preferred_username` claim and nothing else: a header such as `X-Auth-Request-Preferred-Username` is ignored. Failures use the problem body described under [Errors](#errors).

| Status | When |
| --- | --- |
| 401 | The token is absent or fails a check. `detail` names the check: `absent`, `malformed`, `algorithm`, `key`, `signature`, `issuer`, `audience`, `expiry` or `not before`. It never repeats the token. |
| 403 | The claim is absent, is not a string, or cannot name a folder: lower case letters, digits, dots and hyphens, 1 to 58 characters, no `..`. A `POST` that looks cross-site also answers 403 (see [Starting an import](#starting-an-import)). |
| 413 | A request body over 64 KiB. |
| 503 | The realm's keys cannot be had, or the service is stopping and takes no new work. |
| 500 | Anything else; the server log has the cause. |

Request headers get 10 seconds to arrive and are capped at 64 KiB.

### Listing archives

`GET /api/archives` lists the objects under `packages/npm/`, then under `packages/pip/`, in the bucket `user-<name>`, where `<name>` is the checked user. The request carries no bucket, prefix or user: a query parameter or header that names one is ignored. One MinIO call per folder reads at most 1,000 keys. The list reads no archive.

The answer holds `minioConfigured`, `bucket`, `folder`, `folders`, `bucketMissing`, `truncated`, `unencrypted` and `archives`. `folders` is `["packages/npm/","packages/pip/"]`. `folder` stays `packages/npm/` for clients written for sealift 0.6. Each archive has `key`, `ecosystem` (`npm` or `pip`, its folder's), `size`, `modified`, `importable` and, when it cannot be imported, a `reason`. Since 0.8.0 it also has `signature`, what the list's check found: `verified`, `unsigned`, `unknown-key`, `mismatch`, `unreadable` or `not-checked`. `files` lists the archive, `manifest.json` and `manifest.json.sig` of its folder with their `name`, `size` and `modified`, each when present. A verified archive has `crossing`, read from its manifest after the signature verifies and never before: the `project` its review signs (absent from a manifest of 0.7.0 or earlier), `sealedAt` and `packages`. It also has `declaredSize`, the archive's size as the signed manifest states it. An `unknown-key` archive has `signerKeySha256`, the key that `manifest.json.sig` names, only when it is 64 lowercase hex digits; the service never trusts it. A list from 0.7.0 or earlier has none of these fields. An archive the user has already imported also has `latestImport`, the `id` and `outcome` of the newest import of that key made from the archive, manifest and signature now in MinIO. An import counts only when the ETags of all three match, so an upload that replaces the archive, its manifest or its signature under the same name shows no `latestImport` until it is imported.

An archive pairs with the `manifest.json` and the `manifest.json.sig` in its own folder, at the root of `packages/npm/` or `packages/pip/`, or one folder below it. Objects deeper than that are ignored, as is every file that is neither an archive, a `manifest.json` nor a `manifest.json.sig`. A folder pairs only its own objects: a signature under `packages/npm/` never completes a folder under `packages/pip/`.

For each archive that passes the rules below, the list reads its `manifest.json` and its `manifest.json.sig` with the listed ETags, the manifest within 16 MiB and the signature within 4,096 bytes. It verifies the signature with the trusted key before it parses the manifest. Only a failed check reads the key the signature file names, to tell `unknown-key` from `mismatch`. Once the signature verifies, the list reads `formatVersion`, `ecosystem`, the crossing and the declared size. A manifest of the other ecosystem, or a declared size other than the listed one, marks the archive as not importable. The service keeps each result by its bucket, key and the ETags of the manifest and the signature, up to 4,096 manifests, so a new upload of either is checked again. One list checks at most 50 manifests it has not checked before and reads at most 64 MiB. Past either bound, the remaining archives are `not-checked` and stay importable, and the next list checks them. The import checks everything again when it starts.

| Reason | When |
| --- | --- |
| `its name cannot be imported` | The key is not under `packages/npm/` or `packages/pip/`, does not end in `.tar.gz`, has an empty, `.` or `..` segment (also once percent-decoded, and then under the same folder), holds a control character, is not UTF-8 or is over 1,024 bytes. |
| `the folder holds more than one archive` | Its folder holds two or more archives. Each one is listed with this reason. |
| `no manifest.json in its folder` | Its folder holds no `manifest.json`. |
| `no manifest.json.sig in its folder` | Its folder holds a `manifest.json` and no `manifest.json.sig`. |
| `its manifest is a pip archive's: keep the three files under packages/pip/` | The archive sits under `packages/npm/` and its manifest describes a pip archive. |
| `its manifest is an npm archive's: keep the three files under packages/npm/` | The archive sits under `packages/pip/` and its manifest describes an npm archive. |
| `signed with a key this side does not trust` | The signature does not verify, and its file names another key. |
| `its signature does not match its manifest` | The signature names the trusted key and does not verify. |
| `the archive does not match its manifest` | The listed size differs from the one the signed manifest states. |
| `its manifest cannot be read` | The manifest cannot be read or parsed. |
| `its manifest.json.sig cannot be read` | The signature file has no signature's shape: not ed25519, a key that is not 64 lowercase hex, or a signature that is not 64 bytes. |

| Case | Answer |
| --- | --- |
| No `minio` section in the settings file | 200, `minioConfigured` false, no archive. The service calls no MinIO. |
| MinIO has no bucket for the user | 200, `bucketMissing` true, no archive, and a `message` that names the bucket. |
| More than 1,000 objects under a folder | 200, `truncated` true, with the archives found in the first 1,000 of that folder. |
| MinIO refuses the list of one folder | 200 with the other folder's archives, and a `message` that names the folder and MinIO's reason: `MinIO could not list packages/pip/: ...`, control characters removed, cut to 300 characters. A MinIO policy that does not cover `packages/pip/` yet gives this answer. |
| MinIO is unreachable or refuses the list of both folders | 502. `detail` holds MinIO's reason with control characters removed, cut to 300 characters. |

`unencrypted` names each link that runs over plain `http`: `keySet`, `minio`, `nexus`.

### Starting an import

`POST /api/imports` takes `{"archive": "<key>", "expectedSha256": "<hex>"}`. `expectedSha256` is optional: 64 hex digits received through another channel, and a different archive is refused. A malformed value answers 400 and creates nothing.

The key must pass the same rule as the list. Any key that fails it, lies outside `packages/npm/` and `packages/pip/` or names an object that is not there answers 404, and a key that fails the rule causes no MinIO request. A key that names an archive the list marks as not importable answers 409 with the list's reason, except for the manifest's ecosystem: the start reads no manifest. The attempt checks the ecosystem after the signature and ends `refused` with `the manifest describes a pip archive, and this folder takes npm archives: move the three files to packages/pip/`, or `the manifest describes an npm archive, and this folder takes pip archives: move the three files to packages/npm/`. For a valid key the service lists the archive's folder, reads the description of the archive, its manifest and its signature, and records the key, the ETag and the size of each. The answer is 202 with the import as `GET /api/imports/{importId}` gives it.

The service reads every earlier import of the same objects, not only the newest, and answers 409 for the first one it finds that is queued, running, `incomplete`, `interrupted` or `cancelled`. A `complete` import and a `refused` one do not block a new start. A refused latest attempt published nothing and removed nothing, so starting again, with a corrected `expectedSha256` or none, is the way out of a mistyped digest. An earlier attempt of the same import may have published packages: the new import finds them present. The refused import keeps its attempts and its outcome, and the list then holds both.

A `POST` is refused with 403, and nothing changes, when its `Origin` is not the request's own host (port included), when `Origin` is `null`, when `Sec-Fetch-Site` is `cross-site`, or when `Content-Type` is not `application/json`. A client that sends no `Origin` and sends JSON passes, as `curl` does. Behind a gateway, the gateway must pass the original host for an `Origin` from a browser to match.

| Status | When |
| --- | --- |
| 202 | The import is recorded and queued. |
| 400 | The body cannot be read, or `expectedSha256` is not 64 hex digits. |
| 404 | The key is not an archive in the user's folder. |
| 409 | The archive, its manifest and its signature, with the same ETag each, already have an import that is queued, running, `incomplete`, `interrupted` or `cancelled`: `importId` names it. Also when the settings file has no `minio` section. |
| 502 | MinIO failed to list or describe the archive. |

### Following an import

Imports run one at a time across all users, the first started first. The queue owns an attempt's start and its end. The run writes only the state of each package, as soon as that package ends, so a reader of `GET /api/imports/{importId}` sees the packages move from `pending` to `published`, `present` or `failed` while the attempt is `running`. Another user's id, a missing id and a malformed id all answer 404 with the same body.

An import gives `id`, `createdAt`, the `archive`, `manifest` and `signature` objects (`key`, `etag`, `size`; `signature` is absent from an import recorded by sealift 0.4), `expectedSha256`, `outcome`, `archiveRemoved` and its `attempts`. `outcome` is the latest attempt's: `queued`, `running`, `complete`, `incomplete`, `refused`, `interrupted` or `cancelled`. While the latest attempt is queued, `queueAhead` counts the attempts that run or wait before it, whoever started them. It is never stored, so an import read once it left the queue has none. Each attempt has its `status` (`queued`, `running` or `ended`), its times, its `outcome` and the same `report` that `sealift import -report` writes. `archiveRemoved` is true once an attempt has removed the archive from MinIO (see [Removing the archive](#removing-the-archive)).

| Outcome | Meaning |
| --- | --- |
| `complete` | Every package was published or read back from Nexus with the shipped bytes. |
| `incomplete` | At least one package failed, or the service could not finish reading the archive from MinIO. A read that stops partway fails every package of the manifest with that reason and is never a refusal. |
| `refused` | A check failed, or the archive, its manifest or its signature changed in MinIO since the import was created (`the archive changed in MinIO; start a new import`, reading `the manifest` or `the signature` for `the archive` when that object moved). This attempt published nothing. |
| `interrupted` | The service stopped, or restarted, before the attempt ended. |
| `cancelled` | The user cancelled the attempt (see [Cancelling an import](#cancelling-an-import)). |

An import whose latest attempt ended `refused` may carry `again`, why that attempt may pass on the same files. The service decides it from the attempt's record and the key it trusts now, and never stores it:

| `again` | When |
| --- | --- |
| `key` | The signature check refused the manifest as signed by another key, and the key the service trusts now differs from the `publicKeySha256` the attempt recorded. An attempt with no recorded key never reads as `key`. |
| `service` | The reason is the service's own and begins `could not check the archive: `. |
| `expected-sha256` | The archive matched its manifest and only the sha256 typed at the start differed. |

`again` is absent for any other refusal, and from every answer of sealift 0.10.0 or earlier. It drives the screens only: `POST /api/imports` and the retry accept the same files either way.

An attempt reads the manifest, the signature and the archive from MinIO once each, on condition that each still has the ETag recorded at the start. Its working files sit in a private directory below the import's own and are removed when the attempt ends, whatever the outcome. A read waits at most 60 seconds for the next bytes, and a list or a description at most 30 seconds. The token is checked when a request arrives and not again: an attempt that started goes on after the token's expiry.

Before it reads anything, each attempt, the first included, heads the archive, the manifest and the signature and compares their ETags with the ones recorded. A difference ends the attempt `refused` with the reason above and publishes nothing; an object that is gone or cannot be described ends it `incomplete` (`the signature is no longer in MinIO` for the signature). An import recorded by sealift 0.4 holds no signature, so its attempt heads two objects and then ends `refused` as unsigned.

A `report` is marked `unencrypted` when Nexus, MinIO or the key set is reached over plain `http`.

A report always carries `ecosystem`, `target.python` and `target.glibc`. `ecosystem` is the manifest's once the attempt has read it, and the archive's folder's before. A pip report fills `target.python` and `target.glibc`, leaves `libc`, `node` and `pnpmVer` empty, and names the pip repository under `nexus.repository`. An npm report sends `python` and `glibc` empty. A pip archive whose settings file has no `nexus.pip` section ends `refused` with `the settings name no pip repository: set nexus.pip.repository`, and nothing is read from the archive.

The report carries three fields that `sealift import -report` writes too, described in [The import report](archive-format.md#the-import-report). `publicKeySha256` is the sha256 of the public key the attempt checked the signature with. `archiveChecked` is `true` once the archive passed its checks and `false` before, or when the attempt ended without passing them. Each failed package has a `kind`: `conflict`, `nexus`, `source`, `interrupted`, `mismatch` or `local`. A client reads the kind to tell what to do next and reads `reason` for the words. An attempt that ended before it read the archive because an object changed in MinIO has `archiveChecked` false and no package. An import recorded by sealift 0.4.0 or earlier has none of them, and the service serves it as it is, without a `kind`, without `archiveChecked` and without `publicKeySha256`.

Since 0.8.0 a report also carries `crossing`, set once the signature verifies: the crossing's `project`, `sealedAt` and `packages`, and `review`, the figures of the review the signed manifest carries (`updated`, `cvesBefore`, `cvesAfter`, `carried`, `jumps`). Each package has `size`, the checked file's size. A `nexus` failure has `nexusStatus`, the HTTP status Nexus answered, from 100 to 599, and none when Nexus did not answer. A `conflict` has `nexusUploadedAt` and `nexusUploader` when Nexus's asset search gives them, the account with control characters removed. The search asks for a scoped npm package by its group and name, `group=babel&name=code-frame` for `@babel/code-frame`, as Nexus stores it. Nexus may withhold the uploader from the import account, and the field is then absent. An attempt asked to upload some packages has `retry`, their file names. Reports and attempts written by 0.7.0 or earlier have none of these fields.

While an attempt runs, its report grows in two steps. Before the manifest is read, the packages are empty and `archiveChecked` is absent. Once the manifest is read, the report holds the manifest's `target`, the `archive` and `nexus` objects and every package as `pending`, with `archiveChecked` false and no `outcome`. When the archive passes its checks, `archiveChecked` turns `true`, and each package then moves to its final state. The `outcome` and the `reason` are written with the end.

### Retrying an import

`POST /api/imports/{importId}/retry` takes the body `{}`, or `{"packages": ["<file>", ...]}`, and adds a queued attempt numbered one past the latest. It is accepted whatever the last outcome was, a `complete` import whose archive was kept included, while no attempt is queued or running and the archive is still in MinIO. The earlier attempts and their reports stay as they are. The cross-site rules of [Starting an import](#starting-an-import) apply.

A retry carries nothing over. It reads the manifest, the signature and the archive again, repeats every check (the signature is verified again, with the key the service trusts at that moment), and reads every package from Nexus again, the ones an earlier attempt published or found included. It uploads only the packages that Nexus no longer serves with the shipped bytes, and it ends `complete` only when each package was read back in that attempt.

With `packages`, the attempt uploads only those files, each a failed package of the latest attempt, none twice: the screens send the packages of one cause. Every other package is read from Nexus and never uploaded. One Nexus lacks keeps the kind and the reason the latest attempt recorded, and one Nexus has lost since fails as `nexus`. A list that names anything else answers 400, repeats none of the names, and changes nothing. An empty list retries the whole import.

| Status | When |
| --- | --- |
| 202 | The attempt is queued. The answer is the import with its new attempt. |
| 400 | `packages` names a package that is not a failed package of the latest attempt, or one twice. |
| 404 | The id is malformed, missing or another user's. |
| 409 | An attempt is queued or running (`an attempt of this import is queued or running`), the archive is no longer in MinIO (`the archive is no longer in MinIO`), or the settings file has no `minio` section. `importId` names the import. |
| 502 | MinIO failed to describe the archive. |
| 503 | The service is stopping. The attempt is recorded as `interrupted`. |

An archive, manifest or signature replaced since the import was created is not a 409: the attempt runs and ends `refused`, so the change stays on record.

### Cancelling an import

`POST /api/imports/{importId}/cancel` takes the body `{}`. A queued attempt leaves the queue and ends `cancelled` at once. A running attempt lets the package in flight finish, stops before the next one and ends `cancelled`, and the packages it did not reach fail as `interrupted` with the reason `cancelled before it was published`. Every package already in Nexus stays there, and a cancelled attempt removes nothing from MinIO. An attempt that ended every package before the cancel keeps the outcome it ends with. A cancelled import takes a retry, and blocks a new start of its archive as an incomplete one does. The cross-site rules of [Starting an import](#starting-an-import) apply.

| Status | When |
| --- | --- |
| 202 | The answer is the import, its latest attempt cancelled or stopping before its next package. |
| 404 | The id is malformed, missing or another user's. |
| 409 | The latest attempt has ended, or it runs where this service cannot stop it. |

### Reading a report and the audit

The two read routes answer any request whose token passes the check, whoever started the import. They change nothing. The import's own routes, `GET /api/imports/{importId}`, its retry and its cancel, still answer another user's id with 404.

`GET /api/reports/{user}/{importId}` answers what the report screen shows and nothing more. That is the importer, the dates, the outcome, the archive's folder and file names, the packages in Nexus with the repository's name, the packages not in Nexus with their kind, the crossing, the sealing and importing versions, the archive's size and sha256, the three checks, and `review`. An unknown import, a removed one and an address whose user or id cannot be one all answer the same 404. The answer holds no bucket, no other object key, no Nexus address or answer, no Nexus uploader, no retry list and no log.

| Field | Meaning |
| --- | --- |
| `review.state` | `kept`, `kept-out`, `not-carried`, `not-recorded` (0.7.0 or earlier kept none), `figures` (0.8.0 kept the figures alone), `not-read` (refused) or `waiting` (before the signature verifies) |
| `review.problem` | Why the import kept the review out, naming the field and repeating no value |
| `review.figures` | The review's figures, when the state is `kept` or `figures` |
| `review.signed` | The lists of the kept review: `updates`, `kept`, `jumps`, `left`, `unchanged`, `yanked` and `missing` (each `dependency` the archive does not carry, with its `version`, the `registry` host that lacked it and the `reason`, absent when the analysis left none out), and for an add `added` (each package with its `version`, and `via` for a hidden one) and `peers` (each conflict with its `dependency`, `version`, `peer`, `range`, `projectVersion` and `reason`). Both are absent from an update's review and from every archive sealed by 0.8.0 or earlier |
| `review.cveDatabase` | The UTC day, `YYYY-MM-DD`, of the CVE database the counts come from, when the kept review carries it |
| `archive.receivedSha256` | The sha256 of the archive as the import read it to its end. Absent on a refusal before the archive was read, and from a record written by 0.8.0 or earlier |
| `checks.signature`, `.archive`, `.packages` | `passed`, `failed`, `not-checked` or `not-recorded` (0.4.0 or earlier) |
| `checks.refusal` | The check's own words for a refusal by the signature, folder or archive check, else `The archive could not be checked.` |

`GET /api/audit?from=<time>&to=<time>` lists every user's imports created from `from`, included, to `to`, left out, newest first, both in RFC 3339. Each import carries its crossing, ecosystem, file, package counts, importer, outcome, the review's state and figures, and `carried`: each item carried with a reason, at most 50 items and 32 KiB of reasons and signal facts per import and 4 MiB per answer. `carriedMore` counts the items a row leaves out, and is absent when it leaves none; the import's report lists them all. The answer also holds `more`, the imports past the first 1,000; `damaged`, the records the service could not read, left out and logged; `total`, the imports of the instance; and `oldest`, when the oldest was created. The audit matches the range on the import ids before it reads a record, and reads no kept review.

| Status | When |
| --- | --- |
| 400 | `from` is not before `to`, or they lie more than 32 days apart. The answer repeats neither |
| 429 | Another audit is running: the service reads one at a time |

A `carried` item has a `kind`: `cve`, `jump`, `yanked`, `peer` for a peer conflict an add carried, which adds `peer` with the peer, its range and the project's version, or `missing` for a dependency the archive does not carry. A record written by 0.8.0 or earlier holds no `peer` item. A `signal` item names a signalled package and adds `signals`, its count of signals, and `facts`: each signal's `kind`, the UTC day it was `seen`, its `source` and its `fact` in short, such as the account that published the version or the install script it adds. A signal item without `facts` holds its count alone. A `pin` item names the pinned version and adds `from`, the version the resolve would have taken. The review's `signalsChecked` is true when the archive was sealed with signals. A record written by 0.11.0 or earlier holds no signal or pin item and no `signalsChecked`.

A field that a record cannot fill is absent, never zero. A volume written by 0.7.0 or 0.8.0 answers both routes, and reading them changes no stored file.

### Removing the archive

When an attempt ends `complete`, the service removes the archive, then its manifest, then its signature from the user's folder. It does so only if every package of that attempt was published or read back from Nexus, and only after it heads all three objects again and finds the ETags recorded at the start. An import recorded by sealift 0.4 has no signature to remove. The import and every report stay on the data volume.

The attempt's `removal` holds `removed` and a `reason`, and `archiveRemoved` on the import is true when any attempt removed the archive.

| Case | `removed` | `reason` |
| --- | --- | --- |
| All three objects went | true | empty |
| An object has another ETag, is gone, or could not be described | false | names the object and says nothing was removed |
| The archive could not be deleted | false | `could not remove the archive: ...`; the manifest and the signature are kept too |
| The archive went, the manifest could not be deleted | true | says the manifest stays in the folder |
| The archive and the manifest went, the signature could not be deleted | true | `the archive and the manifest were removed, but manifest.json.sig could not be and stays in the folder: ...` |

An `incomplete`, `refused`, `interrupted` or `cancelled` attempt deletes nothing, and a failed removal leaves the import `complete`. A retry after a failed removal checks every package again before it tries to remove anything.

The service stores the `complete` end first and the removal after the delete. A client that reads between the two sees a `complete` attempt with no `removal`. If the service stops in that moment, the attempt stays `complete` with no `removal` and `archiveRemoved` false, whether or not the archive went; check MinIO before a retry.

The ETag check and the delete are two requests, so an object replaced in the few milliseconds between them is still deleted. The check closes the wider window of an upload that lands while the attempt runs.

Stopping the service cancels the running attempt, which ends `interrupted`, and starts none of the attempts still queued. The next start marks those `interrupted` as well and starts nothing by itself.
