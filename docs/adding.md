# Adding packages

This page covers the Add screens of the connected side: Add only, which brings packages across with no project, and Add to a project, which adds packages to a project's set. An add runs the four steps of an update, Check, Analyse, Review and Seal, and its archive imports as an update's does.

## Open Add

The home's **Add** card opens Add packages, whose breadcrumb reads Home, then Add. The title's subline names the deployment's target, such as `Node 22.17.1 · linux x64`. The choice **Add only** | **Add to a project** sits under it, with Add only selected. Nothing reaches the registry before a name is added.

![Add packages with Add only selected: zod 4.6.7 and dayjs 1.11.23, each with its release date, publisher GitHub Actions, licence MIT and 0 known CVEs, and Analyse enabled](assets/add-only.png)

## Check

Type a name and press Enter or **Add**, or paste a list of names separated by commas, spaces or line breaks into Type a package name, or paste a list. Each name becomes a row at once, in the order given. A name already listed is skipped. A row reads `Looking up` until its facts arrive.

A name alone takes the newest version the instance accepts, which the minimum release age sets. `name@version` for npm and `name==version` for pip names a version.

### One ecosystem per add

Add only offers **npm** | **pip**. Add to a project takes the project's ecosystem. While the list holds a row, the choice is disabled and reads Remove every package to switch. An add holds at most 50 packages, missing peers included. A paste past that adds names up to the bound and says how many were not added, such as `3 packages not added: an add holds at most 50.`

### The columns

| Column | Holds |
| --- | --- |
| Package | The name as typed |
| Version | The version taken. A package with several majors opens the newest version of each major the instance accepts, such as `newest 3.x`; choosing one looks the row up again |
| Released | The version's release date |
| Publisher | For npm, the account the registry names as the version's publisher. For pip, the repository that PyPI's provenance for the file names, or No attestation when the index holds none |
| Licence | The licence as the registry states it. An expression of several shows the first and `+1`, which opens the rest; a version that states none reads Not stated |
| Pulls in | Add to a project only: the packages it brings that the project does not hold. Pressing the count opens each one under the row, in the row's columns |
| Known CVEs | One column with `0` while no row has a known CVE, else critical, high, medium and low. Pressing a count opens each CVE with its severity and `Fixed in` its version, `not on npm` when that version is not published there, or No fixed version |

A fact the registry or the index did not answer for reads Not available. The legend above the rows counts the packages, the known CVEs and the hidden dependencies of the rows looked up, and dates the CVE lists, such as `CVE lists updated today, 14:06`.

### Rows that stop Analyse

| Row | What it says | The fix |
| --- | --- | --- |
| Red | `No package with this name on npm` (or `PyPI`) | **Remove** |
| Red | Breaks the name rule, or the version rule it breaks | **Remove**, then type it again |
| Amber | Too new for this instance, with the date in amber | **Use** the newest version the instance accepts, such as `Use 4.6.7` |

While a row looks up or waits for a fix, Analyse stays disabled with the count before it, such as `2 packages to fix first`. An empty list reads Add a package first.

## Add to a project

Add to a project lists every project the instance keeps, latest crossing first, each with its ecosystem, its package count and the date of its last crossing, or No crossing yet. The names field waits until a project is chosen. With no project, the list reads No project yet: a project appears here after its first Update. **Choose another project** changes it.

The project's name titles the page, and each name is looked up against the project's set, so Check can state what the add does to it before the table.

### A conflict with the project

When the newest version of an added npm package names a peer the project holds outside the range it accepts, Check states it first: `Conflict with react 19.1.0`, then `The newest use-sync-external-store 1.2.2 needs react 18.3.1.` A choice follows between the project's version and the version the package needs. The project's version comes preselected with the newest release of each added package that accepts it. Under the choice, only the other option's consequence, such as `The other choice is a major jump for react and react-dom.` Taking the peer version moves the project's dependencies to it, and Review asks a reason for each major jump under `review.majorJump`.

When no release accepts the project's version, the row keeps the conflict, and Review asks a reason for it.

### A missing peer

A peer that added packages name and the project does not hold shows as an amber row, `Peer dependency`, naming the packages that ask for it. **Add react** (the peer's name) adds it as a row at the newest version the instance accepts in their range. Until then Analyse reads `1 peer dependency to add first`.

## Analyse

**Analyse** resolves and scans the add as it does an update: Add only analyses the added packages alone, Add to a project the project's set with the added packages at the versions Check took. The live log and Cancel are an update's, described in [Workflow](workflow.md#analyse). A failure shows its cause and **Back to Check**, which returns to the list with every package still there.

## Review

![Review of an add to sealift-demo: Ready to seal, known CVEs 46 to 46 by severity, 1 package added, zod 4.6.7 at 50 days by GitHub Actions, 79 packages unchanged, and Seal](assets/add-review.png)

Review opens on `Analysed today at 20:01 against the CVE database of 1 Dec`. What needs you comes first, then the known CVEs before and after by severity, then the groups:

| Group | Holds |
| --- | --- |
| `packages added` | Each package the add names, with its version, release age, publisher and counts by severity. Open by default |
| `hidden dependencies` | The packages they bring that the project did not hold, under the package that brings them (`via zod`). 15 rows, then `Show all` with the count |
| `packages unchanged` | Add to a project only: the project's packages the add leaves as they were |

An add with no project shows no before figure and no unchanged group.

### What needs a reason

| Item | What Review says |
| --- | --- |
| A peer conflict | `1 peer conflict in the packages added`: the package and version, its peer range, the project's version, then either `use-sync-external-store 1.4.0 accepts react 19.1.0.` or `No use-sync-external-store release accepts react 19.1.0.` With Reason missing, **Remove** and **Decide** |
| A known CVE with no fixed version | As in an update: Reason missing and **Decide** |
| A major jump, such as one the conflict's choice made | In a band of releases that need a reason, the fact, such as `react 18.3.1 to 19.2.0 leaves its major line.`, with Reason missing and **Decide** |
| A yanked pip release | In the same band, such as `xlsx 0.18.5 is yanked.`, with Reason missing and **Decide** |

A package with several peers in conflict, such as react and react-dom, takes one reason. **Decide** opens the panel with the peer dependency, the newest version and the publisher, then **Carry** with a reason or **Leave out**; the reason is signed with the archive and read at import. The row then reads Reason recorded. Review asks the instance which reasons the add needs, through the same rules the export applies, and asks those alone: a conflict or a CVE the project already held before the add asks none. A reason the instance finds wrong shows under Reasons to fix.

Removing or leaving out a package takes it, and every hidden dependency only it brings, out of the add, and every figure follows.

### Refused

Where the policy sets a rule to `refuse`, the item shows in a red Refused band with the instance's own words, such as `xlsx 0.18.5 keeps CVE-2023-30533 and CVE-2024-22363, which no version fixes, and cannot cross.`, and one exit, **Remove xlsx**. A pip package, which Review cannot remove, reads Take xlsx out at Check, with **Back to Check**. [Settings](settings.md#review-rules) lists the rules, `review.peerMismatch` among them.

### Seal

While an item waits, Seal stays disabled with what opens it, such as `Opens once use-sync-external-store has a reason.` With nothing waiting, Review reads Ready to seal and **Seal** is enabled. If the instance refuses the export, its cause shows under Seal.

While the instance prepares its tools after a start, Review reads This instance is still preparing its tools, and Seal stays disabled with `Opens once its tools are ready.` Review asks the instance again every 5 seconds and shows its answer once the tools are ready, with no reload. **Follow their preparation on Home** opens the page that lists them.

## Seal

Seal is an update's: the same archive, signature, download and fingerprint, described in [Workflow](workflow.md#seal). The archive holds the added packages and their trees and the peer versions the conflict's choice moved. The signed review names each package the add brings, with the package that brings a hidden one, and each peer conflict carried with its reason. [Archive format](dev/archive-format.md) lists both lists.

An Add only crossing is named after its packages, such as `zod` or `zod +2`, and Projects and the home list it under that name. An add to a project keeps the project's name.

## On the Offline side

The import of an add's archive reads as an update's. Its report lists `Packages added` and each peer conflict with its reason, and the audit counts each carried conflict as `1 peer conflict`. [Importing](importing.md#an-imports-report) describes both. The import of sealift 0.8.0 imports the same archive complete and ignores the two lists.

## Checked in the lab

On commit 184b1cd, the lab added `zod` alone and `use-sync-external-store@1.2.2` to a react 19 project with its peer conflict carried, sealed both, and imported both complete with this branch's importer and with the 0.8.0 importer; the report and the audit showed the added packages and the reason as signed. The later fixes, one reason per package for several peers in conflict and Review asking the instance which reasons it needs, are covered by the tests and the browser gate, not by a second lab run. [The lab](../lab/README.md) gives the steps.
