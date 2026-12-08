# How sealift chooses

This page explains how sealift picks the version it proposes for each dependency, what each signal on a candidate means, why the proposal can be older than the latest release, when a seal needs a reason in words, and the terms the review's info buttons explain.

## The short version

For each direct dependency, sealift proposes the version with the fewest CVEs, counted by severity, inside the dependency's current line. Among versions tied on CVEs, it takes the smallest jump from the current version, then the lowest version. A version that is too recent, does not run on your Node, does not resolve, or is deprecated is never proposed.

By default, sealift never proposes a version outside the line: it names one as the dependency's jump. Jumps that must move together form a family. An export that takes a jump, or keeps a CVE that no version fixes, needs a reason, and the signed manifest carries the reason to the import side.

## Which versions are candidates

The candidates for a dependency are its stable releases newer than the current one, as the npm registry lists them. Pre-releases such as `5.0.0-beta.1` are left out.

sealift resolves each candidate in isolation with pnpm: the dependency at that version, plus the project's own version of each peer dependency it declares. It then scans what the resolution pulls in with Trivy. A candidate's CVEs are those of the version itself and of everything it installs.

Some candidates are resolved first, and shown first in the review. They are the key versions:

- for each version Trivy names as fixing a CVE, the lowest candidate at or above it;
- the latest patch in the current minor;
- the latest release in the current major;
- the latest release overall.

**Show all 22 newer versions** in the review, with the count for that dependency, lists the others.

## Ranking by CVE count

sealift counts a candidate's distinct CVEs by severity: critical, high, medium, low, unknown. It compares two candidates one severity at a time, from the most serious:

| Candidate | Critical | High | Medium | Low | Rank |
| --- | --- | --- | --- | --- | --- |
| A | 0 | 3 | 0 | 0 | 2 |
| B | 0 | 2 | 9 | 9 | 1 |
| C | 1 | 0 | 0 | 0 | 3 |

B wins over A because it has fewer high CVEs, whatever its medium and low counts. C comes last because of its one critical.

When candidates tie, sealift takes the smallest jump: a patch in the same minor first, then a minor in the same major, then a new major. When they still tie, it takes the lowest version.

sealift proposes nothing when no candidate inside the line has fewer CVEs than the current version. The dependency then shows under unchanged.

## The current line

A dependency's line is the range npm's caret gives its current version, the versions `^4.17.1` would accept:

| Current | Line | Inside | Outside |
| --- | --- | --- | --- |
| 4.17.1 | major 4 | 4.17.3, 4.22.3 | 5.0.0 |
| 0.18.0 | 0.18 | 0.18.9 | 0.19.0 |
| 0.0.3 | 0.0.3 | no newer version | 0.0.4 |

From 1.0.0, the line is the major version. Below 1.0.0, semantic versioning promises nothing between minor versions, so the line is the minor version, and below 0.1.0 the patch version.

sealift proposes only inside the line, since a move inside it should not break the project. The policy key `review.proposeOtherMajors` widens the search to every candidate, as sealift 0.7.0 did. [Settings](settings.md#review-rules) lists the policy's review rules.

## The jump

A dependency with a newer line names its jump: the first candidate outside the line, in the order a proposal is taken. That is the fewest CVEs, then the smallest jump, then the lowest version. A blocked candidate is never a jump. A jump may carry more CVEs than the current version: it shows where the next line stands, and sealift never selects it for you.

## Python pins

A pip pin's candidates are the releases newer than its pin that the index lists. A candidate can be proposed or chosen only with a wheel for the target, unyanked, and past the minimum release age. Each candidate is resolved with uv and scanned with Trivy, as an npm candidate is with pnpm. The key versions go first, then the pin's major from the newest down: 30 candidates per pin and 1,500 per analysis. A candidate past that bound reads Not analysed in Review, and you can still choose it.

A pin's line is its major: the epoch and the first release segment, so Django 4.2.16 stays inside 4. A version whose first segment is 1000 or more reads as a date, such as 2023.7.22, and never jumps. sealift proposes inside the line by the same ranking as npm: fewest CVEs, then the smallest jump, then the lowest version. The jump is the best candidate outside the line.

A version that cannot be proposed shows why in its row: No wheel for the target, Too recent, Yanked, or Does not resolve, when uv cannot resolve it with the pin alone. Such a version cannot be chosen.

The analysis then resolves the proposed set whole. When two proposals conflict, it takes back the one uv names, one at a time, to the next version of its major, and the analysis log says `took back`. A proposed set always installs.

A package that no file pins follows the resolution. It moves with the pins that pull it in, lists under packages pulled in with that pin, and asks no major-jump reason.

A CVE fixed only in a release with no wheel for the target counts as a CVE with no fix. Review lists it in the band known CVEs with no fix for the target, with fixed in 2.0.1, no wheel for the target, and it asks the reason a CVE with no fix asks.

## Families

Some jumps cannot happen alone. react-dom 19.2.0 declares the peer dependency `react ^19.2.0`, which excludes react 18.3.1 and admits react 19.2.0: react-dom cannot jump to 19 unless react does. sealift groups such dependencies into a family. Two dependencies with jumps join when one of these holds:

- the jump version of one declares a peer dependency on the other, with a range that excludes the other's current version and admits its jump;
- one is the other's `@types` package: `@types/react` for `react`, `@types/babel__core` for `@babel/core`.

A family holds two members or more. It is named after the member the others name most, with the line of its jump: `react 19`. A project on react, react-dom and `@types/react` 18, each with a jump to 19, gets one family, `react 19`, with all three.

Peer ranges decide, never names. react-router-dom 7 declares `react >=18`, which admits react 18.3.1, so react-router-dom 7 can jump alone and stays out of the `react 19` family. A family the peer dependencies do not declare goes unseen: each of its members then asks a reason of its own.

## Reasons

Three things need a reason before the export:

| What the selection carries | One reason per |
| --- | --- |
| A version outside its dependency's line | family, or lone dependency, it takes out of its line |
| A CVE that no version fixes, in a version the archive holds | dependency, for all such CVEs of the versions it holds |
| A dependency the registry or index does not hold, left out of the analysis | dependency |

A dependency left out of the analysis asks its reason whatever the selection, since the archive never carries it. The signed review names it with its version, the registry that lacked it and the reason. No policy key refuses it. Before it signs, the export asks the registry again: when the registry now holds the version, or the deployment now points at another registry, the export fails and asks for a new analysis.

A CVE counts as without fix when Trivy names no fixing version for it. An analysis made by sealift 0.7.0 recorded no fixing versions, so each of its CVEs counts as without fix. Run a new analysis to get them.

The versions an archive holds are the selected ones, plus the current ones when the export includes the project tree. A dependency the selection leaves out keeps its current version on the air-gapped side, so a CVE without fix in that version also needs a reason.

With the project tree, the project's own scan counts too. A CVE without fix on a package that no dependency's own scan names belongs to each direct dependency whose tree in the shipped lockfile holds that package. That dependency needs the reason, and the signed review lists the CVE under it, with the package named. When the lockfile places the package under no direct dependency, the export is refused.

These ask no reason:

- a CVE whose only fix is in another line: it has a fix, even if the selection does not take it;
- a CVE with a fix that the selection leaves, by keeping the current version or by choosing another one;
- a move inside the line, the proposal included, unless the version it takes keeps a CVE without fix.

The signed manifest still lists each of these CVEs, with the versions that fix it.

A reason holds 1 to 300 characters once trimmed, on one line. Letters, marks, numbers, punctuation, symbols, the plain space and the no-break spaces of French and CJK typography (U+00A0, U+202F, U+3000) pass; a tab, a line break, a control character, a line or paragraph separator, a bidirectional override or any other format character does not. The import side reads the reason by the same rule.

The deployment's policy can refuse instead. With `review.majorJump: refuse`, an export that takes a version outside its line is refused whatever reason it holds; `review.cveWithoutFix: refuse` does the same for a CVE without fix in a version the archive holds. A dependency the selection leaves out still asks a reason under `refuse`, since the archive does not carry it.

The server checks the reasons of every export, whatever the client. A refusal names each dependency, version and CVE that lacks a reason, one problem per line, and never repeats a reason's text:

```
express 4.17.1 to 5.1.0 leaves major 4 and needs a reason
html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and needs a reason
reason 2 (major-jump) covers nothing the selection takes
```

Under `refuse`, the problem names the policy key: `review.majorJump is refuse: react 18.3.1 to 19.2.0 cannot cross`.

A pip export asks one reason per package for each of four things:

| What the set carries | Since |
| --- | --- |
| A major jump | the previous crossing of the same project |
| A known CVE that no version fixes | always |
| A yanked release | always |
| A dependency the registry or index does not hold, left out of the analysis | always |

A pip major jump changes the epoch or the first release segment of the version, such as Django 4.2.16 to 5.1.4. Python makes no semver promise, so the first segment stands for the major. A version whose first segment is 1000 or more reads as a date, such as 2023.11.17, and never jumps. With no previous crossing, nothing jumps. `review.yanked: refuse` stops a yanked release whatever its reason, and Review says so before **Seal**. [Python projects](python.md#yanked-releases) shows it.

[Workflow](workflow.md#what-needs-a-reason) shows where the review asks for them. [The air gap](air-gap.md#the-review-in-the-manifest) describes what the manifest carries.

## Why the oldest version that fixes the most

A release with no known CVE may have none because nobody has looked at it yet. An older release with the same count has had more time in use and more eyes on it. Taking the lowest version among equals also keeps the jump, and the risk of breaking the project, as small as it can be.

## Signals

A signal is a fact about a candidate worth a look. The review shows each one under the candidate, with its evidence.

The first four block a candidate: sealift never proposes it, and the review does not let you choose it.

| Signal | Meaning |
| --- | --- |
| `too-recent` | Published less than the minimum release age ago, 14 days by default, or with no publication date in the registry |
| `node-mismatch` | Its `engines.node` excludes the target's Node version |
| `does-not-resolve` | pnpm could not resolve it with the project's peer dependencies |
| `deprecated` | Its author deprecated it on the registry |

The other four inform:

| Signal | Meaning |
| --- | --- |
| `install-script-added` | It runs an install script; the current version does not |
| `provenance-lost` | The current version has a provenance attestation; this one has none |
| `publisher-changed` | A different npm account published it |
| `major-jump` | It leaves the current line: `leaves major version 4`, `leaves 0.18.x` |

## Supply-chain signals

A supply-chain signal is a fact about a package entering the project that says who published it or what it runs, whatever its CVEs. The analysis reads them once. An npm analysis reads them for every package a candidate's tree holds that the project's own resolve does not. A pip analysis reads them for every package of the set, with a wheel, that the last sealed crossing did not hold at that version.

| Signal | Meaning | Source |
| --- | --- | --- |
| `new-publisher` | An account that published no earlier version published this one. On pip, an account gained a role on the project | The registry's packument, or the index's project roles |
| `provenance-gone` | The earlier version carried a provenance attestation and this one carries none, or both carry one and their provenance names another repository | The registry's attestation address |
| `look-alike` | Its name is close to a popular package's name, or equals a name the project already holds once `-`, `.` and `_` are ignored | A popular-names list, dated by its version, or the project |
| `new-package` | Its first version is less than 30 days old, or it has fewer than 3 versions, by default; `review.newPackage` in the policy sets both | The registry or index |
| `install-script` | It runs an install script the earlier version did not | The registry's packument |

The analysis and the signed review list the packages with a signal by their number of signals, most first, then by their first kind in the table's order, then by publication date, newest first, then by name and version.

A package with a signal asks a reason of kind `signal`, one per package whatever its count of signals. Packages of one npm scope that share the same new publisher and no other signal ask one reason for the group. One reason covers every signal of its package, and a group's reason covers each of its names.

A package OSV lists as malicious, under a `MAL-` id, never crosses: the check refuses it, the analysis blocks it, and the export asks OSV again before it seals. The analysis asks OSV about every package a tree holds, the project's own tree included, so a version the project already held and OSV listed since blocks each candidate that keeps it, and the check refuses a selection that ships it and names the project's tree. The signed review carries each signalled package with its raw facts, the day they were read, their source and its reason, so the import side reads the same facts without asking any registry.

### Decide on a signalled package

**Decide** on a signalled package shows the facts the analysis read. It names the publisher of this version, the earlier publishers since when, and the provenance. The attestation of the version before shows its statement sha256 folded, with a copy button. The version's known CVEs show when the analysis lists them, and a hidden dependency shows the packages it is pulled in by. The choices depend on the package:

| Package | Choices |
| --- | --- |
| A direct dependency of an update | **Carry** and the signalled version, such as **Carry 2.9.4**, with a reason, or **Keep** and the version the project already has, such as **Keep 2.9.3**, which holds that version as Leave out does and asks no reason |
| A hidden dependency of an update | **Carry** and the signalled version with a reason, or **Pin** and the offered version, such as **Pin 2.1.3**, with a reason |
| A package an add brings | **Carry** with a reason, or **Back to Check**, where the package that brings it can go |
| A pip package | **Carry** with a reason |

Keeping a hidden dependency's parent does not hold the hidden dependency itself: pnpm resolves it again. **Pin** offers the newest version, published by an account that published the earlier versions, that every range asking for the package in the selected tree accepts and the minimum release age allows. Under the choice, Decide lists the CVEs of the version the project held whose fix lies above that version, or says "Known once analysed" when the project held none. When no version fits, Pin is disabled and its cause shows under it.

**Record** on Pin queues a new analysis of the same project that holds the package at that version in every resolve, and opens Analyse. The project's stored files do not change, so the importing team carries the pin into the project's own files. Retry and Start again keep the pin; Update and Replace drop it. The new Review lists each pinned hidden dependency with its reason as given, sends that reason with the seal, and the server checks it again. A pip package has no Pin: its publishers are roles on the project, not on a version.

## The minimum release age

A new release gets 14 days before sealift proposes it. The wait gives the package's users and the registry time to find a bad or compromised publish, and to pull or deprecate it. The same wait applies to the uv release sealift installs at start. Trivy is pinned in sealift's binary instead, by version and sha256.

The wait also covers what a version pulls in: every resolution holds the packages under it to the same age. The exact versions your `package.json` pins and the version under test stay exempt, since sealift judges those itself. A project on a version younger than the wait can fail to resolve when that version pins equally young packages: the analysis names the package, and a shorter wait in the policy file gets past it.

The policy file's `minReleaseAgeDays` sets the wait, from 1 to 90 days, as [Settings](settings.md#minimum-release-age) describes.

## The review groups

The review sorts packages by the selection, in this order:

| Group | When |
| --- | --- |
| updated | The selection moves the package to a new version |
| kept on their major | The analysis named a jump the selection does not take. **Jump** takes it, with a reason |
| unchanged | Any other package |

A package that needs a reason, for a jump the selection takes or a CVE with no fixed version, shows in the Reasons block above the groups.

Inside 0.x, semantic versioning makes no promise between minor versions, so `0.21.1` to `0.33.0` may break as much as a major jump, and counts as one.

## A worked example

The demo project in [Getting started](getting-started.md) pins express 4.17.1, which carries 14 CVEs: 5 high, 3 medium, 6 low. Its line is major 4. Its key versions:

| Version | CVEs | Signals | Outcome |
| --- | --- | --- | --- |
| 4.17.3 | 4 high, 3 medium, 6 low | | In the line, fewer CVEs |
| 4.19.2 | 4 high, 2 medium, 6 low | `publisher-changed` | In the line, fewer CVEs |
| 4.20.0 | 2 high, 3 medium, 4 low | `publisher-changed` | In the line, the fewest of these key versions |
| 4.22.3 | none | `too-recent`, `publisher-changed` | Blocked: released 9 days ago |
| 5.0.0 | 3 medium, 2 low | `publisher-changed`, `major-jump` | Outside the line, more CVEs than 5.1.0 |
| 5.1.0 | none | `publisher-changed`, `major-jump` | The jump |
| 5.2.1 | none | `publisher-changed`, `major-jump` | Outside the line, same count and jump as 5.1.0, higher version |

4.22.3 would fix every CVE without leaving major version 4, but it is 9 days old. sealift keeps express in major 4: it proposes the unblocked 4.x candidate with the fewest CVEs, among 22 newer versions. 5.1.0 has no known CVE and 18 months in use, so it is express's jump. Choosing it asks a reason before the export. Once 4.22.3 is 14 days old, a new analysis proposes it.

sealift 0.7.0 proposed 5.1.0 here, a major jump. `review.proposeOtherMajors: true` brings it back.

## After the choice

Step 10 of the analysis resolves the whole project with every proposed version at once. A peer dependency the proposals leave unmet, and the project as given does not, also counts as a conflict, even though pnpm only warns about it. When they conflict, the analysis still finishes: the review shows the warning above the summary, and the log holds pnpm's output. Each proposal stays selectable. The export packs each selected version as the analysis resolved it, on its own, so it does not catch the conflict either: the install on the air-gapped side does. The members of a family are no exception: the export does not resolve their jumps together. When the log shows one, choose another version for one of the conflicting dependencies, or keep its current one.

## Terms

The review explains three terms with an info button beside their first place on each screen. Each button links to its section here.

### Known CVEs

A CVE is a publicly listed security flaw, named by an id such as CVE-2024-4068. Known CVEs counts the ones Trivy found in the versions an analysis scanned. Review shows the count today and with the selection, and Ready to seal shows it before and after. A flaw with no published CVE does not count.

### Severity

Each CVE is rated critical, high, medium or low by the harm it can do, or unknown when it has no rating. sealift ranks versions by these counts, the most serious first, as [Ranking by CVE count](#ranking-by-cve-count) shows. Ready to seal shows the count per severity under By severity, and each CVE row shows its rating.

### Major jump

A major jump moves a package to a new major version, such as 4.x to 5.x, or to a new minor inside 0.x. It may break your code, so sealift never takes one for you, and a seal that takes one needs a reason. Review lists such packages under kept on their major, with **Jump**, and the Jump panel shows the version change.
