# Python projects

sealift carries Python packages across the air gap as it carries npm packages: it resolves a project's requirements files, scans the set for known CVEs, packs the wheels in a signed archive, and the import publishes them to a pypi hosted repository in Nexus. This page follows one Python project from its files to an install on the air-gapped side. The connected side's screens cross a Python project in the same four steps as an npm one: Check, Analyse, Review and Seal. The import screens take Python archives as they take npm ones.

## What a project holds

A Python project holds one or more requirements files, resolved together for one target. Each file pins exact versions with `==`, and may include another file of the same project with `-r` or `-c`. A pin may carry `--hash=sha256:` options. sealift reads every file before it stores anything, and refuses:

- a range (`>=`, `~=`), a URL, a local path or any option other than `-r`, `-c` and `--hash`;
- the same package pinned at two versions in two files, naming both files;
- a file above 1 MiB, more than 32 files, or a file name it cannot store.

A refusal answers 400 with one entry per refused line and creates nothing. [The API](dev/api.md#pip-projects) gives every rule.

## The target

A project resolves for one target: a Python version, `linux`, `x86_64`, a glibc version, and the uv release that resolves. The default is Python 3.11.2 with glibc 2.28 and uv 0.13.7; the deployment's policy file can set another, under `targets.pip` ([Settings](settings.md#python-target)). Read the exact values on a machine of the air-gapped side:

<!-- illustrative -->
```sh
python3 -VV
ldd --version
```

The first line of each gives the Python version and the glibc version. Check shows the target on one line, such as `pip · Python 3.11.2 · linux x86_64 · glibc 2.28`. Its info button, What the target is, names the same two commands under Check on one of them.

sealift records one wheel per package for that target. A package with no wheel the target can install, such as one published as a source distribution only, shows in Review in a red block, such as 1 package with no wheel for the target, with the file and line that pin it. Seal stays disabled until the files change. When another package needs it and no wheel of its version installs on the target, the analysis fails and names it.

## Cross in the web

**Update** opens the drop zone: Drop a package.json or requirements files, and **Choose files**. Drop every requirements file of the project at once. Check lists one row per file, such as `requirements.txt 4 pins`, and asks the project's name in the title. Until it is written, the text before **Analyse** reads Name the project first.

![Check: two requirements files, the target line and Compliant](assets/pip-check.png)

Compliant opens on five checks, such as 5 checks passed:

| Check | What it asks |
| --- | --- |
| Exact versions | every pin uses `==` |
| PyPI only | no URL, path or other index |
| Supported options | `-r`, `-c` and `--hash` only |
| Included files | each file that `-r` or `-c` names is dropped too |
| One version each | the files agree on each package's version |

A failing check names each line as written, with its file and line.

**Analyse** opens the crossing on Analyse, which shows each step with its live log. Review then compares the set with the previous crossing of the same project, found by its name. With none, it counts the known CVEs alone. The title says what is left, such as 2 things need you, and the line under it reads Known CVEs, such as 39 to 25, then the target.

![Review: a CVE with no fixed version and a yanked release, each with Reason missing](assets/pip-review.png)

What holds **Seal** comes first: the red block of packages with no wheel, then the reasons, in three bands. A major jump since the previous crossing has **Jump**; a known CVE with no fixed version and a yanked release have **Decide**. Each panel holds the facts and a reason of 1 to 300 characters, with **Record**, and **Replace files** beside it. [How sealift chooses](how-sealift-chooses.md#reasons) lists the three reasons.

The other packages fall into groups, each a row with its count, such as 1 pin changed, 1 package added, 1 package with a fix in a newer release and 10 packages unchanged. With no previous crossing, the last group counts packages alone, such as 10 packages.

**Replace files** opens Update with the project's name kept: drop the changed files and press **Analyse** for a new crossing.

Once nothing waits, the title reads Ready to seal. The head counts the known CVEs by severity, and Wheels for Python 3.11.2 · linux x86_64 · glibc 2.28 lists what **Seal** downloads per platform, such as Any platform 13 wheels 8.7 MB, with Source distributions 0 and the total.

![Ready to seal: the reasons carried, the packages that keep a fixable CVE, and the wheels per platform](assets/pip-ready.png)

### The proposal

Review opens on a proposed version for each pin, chosen as [How sealift chooses](how-sealift-chooses.md#python-pins) describes. The pins fall into three groups: pins updated, open first, with Known CVEs fixed, Left and Release age; pins kept on their major, with Kept to next major; and pins unchanged. Each row names the pin over its file and line. Packages pulled in lists the packages no file pins, each with the pin that pulls it in, such as via flask.

### The versions in place

The chevron on a pin's row opens its versions in place: Current, then the key versions with Proposed on the one sealift proposes, each with its known CVEs, its release age and the reason it cannot be chosen, such as No wheel for the target or Too recent. Current counts the CVEs of the pinned package alone, and a newer version those of every package it resolves with, as the list says under it. **Show all 41 newer versions** lists the rest. A version past the analysis's bound reads Not analysed and can still be chosen. Under Outside major 4, **Jump** moves the pin to the next major and asks its reason in the Jump band.

### The chosen set

A choice that departs from the proposal changes the set uv must resolve. Review shows Checking the set with your choices while the server resolves it, against the same index, target and minimum release age as the analysis. **Seal** opens once the set resolves. When it does not, Review shows The set with your choices does not resolve, with uv's cause, and **Seal** stays closed. Sealing reads the resolved set and resolves nothing. Review opened again from Sealed shows the picks the last archive sealed, every pin as written when that archive moved none. When the record of its rewritten files does not read, Review says so and shows the proposal. **Seal** on a changed choice makes a new archive.

### Sealed

Sealed is the npm page with the wheels counted, such as `packages_pip.tar.gz · 14 wheels · 8.6 MB`, and the archive's fingerprint.

![Sealed: the three files to carry and the fingerprint](assets/pip-sealed.png)

### The rewritten files

Under the files to carry, Update your requirements files gives back the project's files at the versions the archive ships, such as 3 pins changed in 2 files · as read at Analyse. Each file keeps its comments and lines, and each row opens the lines as written before and after. **Download 2 files** gives them all as `requirements.zip`, and each row downloads its own file. The integration run at commit fb4c494 installed rewritten files with `pip install --require-hashes` from the archive's wheels on Python 3.11, for the proposal and for a chosen set.

A pin written with `--hash` gets the sha256 of each file the index lists for the new release, and its file shows a green rewritten chip. The hashes are narrowed or dropped in these cases:

- A file of the release that is yanked, has no upload time or is newer than the minimum release age is left out of the pin's hashes. The file still shows rewritten, and pip refuses that file at install.
- A file the index lists with no sha256 is left out the same way.
- When the index lists no sha256 for the release, the pin loses its hashes and the file shows dropped.
- When the release lists more than 300 files, the pin loses its hashes and the file shows dropped.

The manifest signs the rewritten files, and the import keeps them for the import's user. Past 32 files or 4 MiB of text in total, the list is left out of the manifest. Sealed then says These files are not in the archive, and the files are served only from Sealed: carry them yourself. The import keeps none of them.

A lab run of this crossing on PyPI's live index, at commit 30a417b, showed the following. Later commits were not run in the lab. requests 2.32.0 is yanked and psycopg2 2.9.10 publishes Windows wheels only, so the first Review showed psycopg2 in the red block. The archive's sha256 matched the fingerprint, and the import of sealift 0.7.0 published its 14 wheels.

## Wheels

A wheel is a package built ahead for one Python version and platform, which pip installs without running any of its code. A source distribution runs code during its build, so none crosses. sealift picks one wheel per package for the target. A package with none fills the red block in Review, which names what the index publishes, such as Publishes wheels for other platforms only. Pin another version that has a wheel, or another package, then press **Replace files**.

A wheel can fit the platform and still refuse the target's Python: its Requires-Python, such as `>=3.11.5`, asks for a newer one. The row then names both versions, such as Needs Python >=3.11.5, the target runs 3.11.2. A CVE whose fixing release asks for a newer Python reads the same way. Its reason row says fixed in 3.0.2, which needs Python >=3.11.5. **Decide** shows Fix needs Python >=3.11.5 at the top, and its Fixed in line reads 3.0.2 and later; the fix needs Python >=3.11.5, the target runs 3.11.2. When the Requires-Python is all that holds the fix back, **Decide** also offers **Use Python 3.11.5 and analyse again**. It moves the project's target to that Python and analyses the shown analysis again, with the pins it left out still left out. The platform and uv's version stay. The runtime that installs these packages must run that Python too. Decide refuses the change and shows why while a job of the project is queued or running, or when the target's Python changed since the Review was read.

A pin the index does not hold, a project it does not know or a version it names in no file, shows in the red block as Not on <host>, the index's host, such as Not on pypi.org. Beside **Replace files**, **Analyse without <name>** starts a new analysis that leaves the pin out of what uv and the index read. The stored files stay as they were. It is offered for 1 to 10 such pins, fewer than half of the pins of the project.

## Yanked releases

The publisher of a release can yank it from the index, most often for a bug. pip still installs a yanked release when a file pins its exact version. Review lists each one under yanked release, and its **Decide** panel quotes the index's reason, or reads No reason given.

By default, a yanked release crosses with a reason written for it. The signed manifest carries the index's reason and yours, and `summary.md` lists the release. Under `review.yanked: refuse` ([Settings](settings.md#review-rules)), the band reads 1 yanked release, refused by this instance, and its row reads Refused by this instance's policy, with no reason to write. The text before **Seal** names the release, such as This instance refuses every yanked release: requests cannot cross. Pin another version, then press **Replace files**.

## Supply-chain signals

Check refuses an added pip release that publishes no wheel for the target: the project's, or the default pip target for Add only. Its row sits in the red Refused block and says what the release publishes instead. A release with no wheel reads `Only a source distribution for Python 3.11 on linux x86_64.` A release whose every wheel is for another platform or Python version, such as pywin32 with its Windows wheels, reads `No wheel for Python 3.11 on linux x86_64, only wheels for other platforms.` A release whose wheel fits the platform but asks for a newer Python reads `Needs Python >=3.11.5, the target runs 3.11.2.` When the index holds `<name>-binary` at the same version with a wheel for that target, the row offers **Use psycopg2-binary**, which looks that package up in place of the refused one. Otherwise it offers **Remove**. Check also refuses a version OSV lists as malicious. [Adding packages](adding.md#refused) shows both rows.

The analysis reads signals for every package of the set, with a wheel, that the last sealed crossing did not hold at that version. Review lists them in its Signals band, and **Decide** on a pip package offers **Carry** with a reason only. [How sealift chooses](how-sealift-chooses.md#supply-chain-signals) lists the five kinds and their sources.

PyPI keeps no uploader per file, so a pip New publisher reads the roles on the project from the index's JSON API, at `<index>/pypi/<name>/json`. The analysis compares them with the roles the analysis of the project's last sealed crossing recorded, and names each account that crossing did not record, such as `New role for attrs-release (Maintainer); the last crossing recorded hynek.` The roles are those of the day of the read: an account that gained a role and lost it between two crossings leaves no trace. A project with no sealed crossing raises no New publisher, and its first analysis records the roles for the next one. A crossing sealed before sealift recorded roles leaves nothing to compare with, and the package lists `roles: no earlier record` among the facts not read.

An index that serves no roles, such as a Nexus proxy of PyPI, which has no JSON API, leaves New publisher off for that deployment. Each package then lists `roles` among the facts not read, and the roles the last sealed crossing recorded carry forward to the next one.

## Analyse and export through the API

The calls below go to a sealift that listens on `localhost:8080`. sealift installs the default pip target's uv at start, so create the project once `/healthz` answers 200: its first analysis starts at once. A target that names another uv version installs it during the analysis, under the same checks.

<!-- illustrative -->
```sh
curl -s -F ecosystem=pip -F name=my-service \
  -F requirements=@requirements.txt -F requirements=@requirements-test.txt \
  http://localhost:8080/api/projects
```

The answer gives the project's id. `GET /api/projects/<project-id>` lists its analyses. Follow the analysis until its state is `done`, then read `pipResult`: every package of the set with its wheel, its CVEs, and any package that blocks the export.

<!-- illustrative -->
```sh
curl -s http://localhost:8080/api/projects/<project-id>
curl -s http://localhost:8080/api/projects/<project-id>/analyses/<analysis-id>
```

An empty selection exports the pins as written. A selection equal to the proposal exports the proposed set, and any other exports the chosen set Review resolved through the `selections` routes:

<!-- illustrative -->
```sh
curl -s -X POST -H 'Content-Type: application/json' -d '{"selection":{}}' \
  http://localhost:8080/api/projects/<project-id>/analyses/<analysis-id>/exports
```

Follow the export until it is `done`, then download its files from `GET /api/projects/<project-id>/exports/<export-id>/files/<name>`. [The API](dev/api.md#pip-exports) describes each step and each answer.

## What crosses

Three files cross, as for npm: `packages_pip.tar.gz`, `manifest.json` and `manifest.json.sig`. Record the archive's sha256 on the connected side and send it by another channel. On the air-gapped side, the three files go to `packages/pip/<folder>/` in the user's MinIO bucket.

## Import

The import service lists `packages/pip/` beside `packages/npm/` and imports a Python archive the same way, into the repository that `nexus.pipRepository` names. It keeps the requirements files the manifest signs, and the import's page offers them for download. [Importing](importing.md#requirements-files) covers the screens, and [the air gap](air-gap.md) the checks.

## Install on the air-gapped side

Install from the pypi repository's simple index, with wheels only:

<!-- illustrative -->
```sh
pip install --only-binary :all: \
  --index-url <nexus-url>/repository/<nexus-pypi-repository>/simple/ \
  -r requirements.txt -r requirements-test.txt
```

The lab ran an install at commit f5c6f46 with a project of two requirements files and 173 packages: the import published every wheel, and a Python 3.11.2 machine with no route to the internet installed the whole set from Nexus alone, with no broken requirement.

## Limits

- One wheel per package, for one target: `linux`, `x86_64` and glibc. No macOS, Windows or musl wheels.
- No source distribution: a package without a wheel for the target shows in Review's red block, and Seal stays disabled. One that another package needs stops the analysis.
