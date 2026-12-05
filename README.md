<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/src/assets/brand/lockup-dark.svg">
    <img src="web/src/assets/brand/lockup.svg" alt="sealift" width="320">
  </picture>
</p>

<p align="center">npm and Python (pip) dependency updates for air-gapped networks, scanned, ranked and packed for the kiosk.</p>

<p align="center">
  <a href="https://github.com/MorganKryze/sealift/actions/workflows/ci.yml"><img src="https://github.com/MorganKryze/sealift/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/MorganKryze/sealift/releases/latest"><img src="https://img.shields.io/github/v/release/MorganKryze/sealift" alt="latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="license GPL-3.0"></a>
  <a href="https://github.com/MorganKryze/sealift/pkgs/container/sealift"><img src="https://img.shields.io/badge/image-ghcr.io%2Fmorgankryze%2Fsealift-blue" alt="image on ghcr.io"></a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/review-hero-dark.png">
  <img src="docs/assets/review-hero.png" alt="The review screen: 45 CVEs today and none with the selection, express opened on its candidates, with 4.22.3 held back as too recent and 5.1.0 proposed">
</picture>

## The problem

Updating one npm dependency on an air-gapped network means choosing a version on the connected side, carrying every package it pulls in through the kiosk, and importing them into the offline registry. A version picked by hand often misses a transitive package, carries CVEs of its own, or turns out too new to trust. Each miss costs another round trip through the kiosk, and a round trip takes days.

## What sealift does

On the connected side, from a project's `package.json`:

- scans the project with Trivy and counts its CVEs by severity;
- resolves every newer version of each direct dependency with the project's peer dependencies, and scans each one;
- proposes, for each dependency, the oldest version inside its current major (its minor below 1.0.0, its patch below 0.1.0) that fixes the most CVEs, and holds back any release younger than 14 days;
- names the version outside that line each dependency could jump to, and groups the jumps that must move together;
- flags what deserves a second look: a major jump, a lost provenance, a new publisher, an added install script;
- lets you review the proposal, change any version, or keep the current one, and asks a reason for a major jump or a CVE that no version fixes;
- downloads every package the selection needs, checks each one against the registry's sha512, packs a reproducible archive, and signs its manifest with an Ed25519 key.

A Python project crosses the same way in the web, from its requirements files: one wheel per package for the target, a review against its previous crossing, and a reason for each major jump, CVE with no fix and yanked release. Review proposes a version per pin, opens each pin's versions in place, and Sealed gives back the requirements files rewritten to the shipped versions. [Python projects](docs/python.md) walks through one.

On the air-gapped side, the team receives:

- `packages_npm.tar.gz`, with every package the new versions need, for the Nexus import;
- `manifest.json`, with the hashes of every package and of the archive, and the review: CVE totals, decisions and their reasons;
- `manifest.json.sig`, the Ed25519 signature of the manifest, which the import checks with a public key you carry once;
- `summary.md` and `findings.csv`, with the CVEs before and after, and what remains;
- a CycloneDX SBOM and Trivy's raw report.

## How it works

At start, sealift downloads what an analysis needs and checks each download: Trivy at the version and sha256 its binary pins, Trivy's vulnerability database, pnpm and uv. The home opens once all of them are in place. The deployment sets the targets, the minimum release age and the parallelism in a policy file.

| | |
| --- | --- |
| ![Check: five packages, Compliant, and the target platform](docs/assets/drop-preview.png) | ![The analysis trying newer versions, with the time left and the log](docs/assets/analysis.png) |
| **Check.** Drop a `package.json`. Check runs three checks on it, exact versions, registry only and supported fields, before anything runs. | **Analyse.** sealift resolves and scans every newer version, and shows the step, the time left and the log. The analysis runs on without the page. |
| ![Ready to seal: Known CVEs 46 to 24, 4 packages updated, 1 kept on their major](docs/assets/review.png) | ![Sealed: the three files to carry with the archive's sha256, and four reports](docs/assets/export-done.png) |
| **Review.** sealift proposes a version for each package. A major jump or a CVE with no fixed version asks a reason. | **Seal.** sealift downloads, verifies and packs the archive, signs the manifest, then lists the files to carry and the reports. |

## Quickstart

```sh
docker run -d --name sealift -p 127.0.0.1:8080:8080 -v sealift-data:/data ghcr.io/morgankryze/sealift:latest
```

Open <http://localhost:8080>. The page shows Preparing this instance until the first downloads finish. [Getting started](docs/getting-started.md) walks through a first archive in about ten minutes.

## Documentation

| Need | Pages |
| --- | --- |
| Start | [Getting started](docs/getting-started.md), [Workflow](docs/workflow.md) |
| Use | [How sealift chooses](docs/how-sealift-chooses.md), [Settings](docs/settings.md), [The air gap](docs/air-gap.md) |
| Deploy | [Deployment](docs/deployment.md), [Runbook](docs/runbook.md), [Helm chart](docs/helm.md), [Request to the administrators](docs/admin-request.md), [Troubleshooting](docs/troubleshooting.md), [FAQ](docs/faq.md) |
| Develop | [Contributing](CONTRIBUTING.md), [Architecture](docs/dev/architecture.md), [Ranking](docs/dev/ranking.md), [API](docs/dev/api.md), [Archive format](docs/dev/archive-format.md), [Web](docs/dev/web.md) |

[docs/README.md](docs/README.md) lists every page with a line on each.

## Current limits

- Docker images are not handled.
- The input is a `package.json` whose direct dependencies are pinned to exact versions. Lockfiles, workspaces, `overrides` and `resolutions` are not read.
- sealift proposes new versions for direct dependencies. Transitive packages change through them, and the minimum release age does not apply to them.
- The signature shows that a manifest came from the holder of sealift's private key. It does not show who asked for the export, how old it is, or anything about the reports. A regenerated key, or a lost volume, means carrying a new public key to the import side.
- Families come from peer dependencies and `@types` packages only. Two dependencies that must move together without declaring it each ask a reason of their own.
- The export packs each selected version as the analysis resolved it, alone: it does not resolve a family's jumps together, so a conflict between them shows at the install on the air-gapped side.
- A malicious package passes when it has no published CVE and OSV's malicious-packages list does not name it. The supply-chain signals help a reviewer notice one; they prove nothing about it.
- A look-alike is a name close in spelling to a popular package. A name that only looks like one, such as one with a Cyrillic letter, raises no signal.
- sealift reads whether a version carries a provenance attestation and which repository it names. It does not verify the Sigstore signature.
- PyPI keeps no uploader per file. A pip New publisher compares the project's roles on the day of each analysis, so a role gained and lost between two crossings leaves no trace.
- The popular-names lists ship in the binary, dated by its version. A package that became popular after that date is not on them.
- sealift has no login: keep it on `127.0.0.1` or behind an authenticating proxy.

## License

GPL-3.0. See [LICENSE](LICENSE).
