# Troubleshooting

This page lists the messages sealift shows, grouped by where they appear, with their cause and their fix. Search the page for the words on your screen.

When an analysis or a seal stops, one block names the cause and the action that clears it. The log, folded under the block, holds what pnpm and Trivy wrote, including their own error codes, which the block leaves out.

## Anywhere

### sealift is not reachable

On the home screen, the same problem reads Could not reach sealift.

The browser sent a request and got no answer. The container is stopped, restarting, or the reverse proxy in front of it is down.

Check the container with `docker ps` and its log with `docker logs sealift`, then try again.

### Progress stalls, then jumps to the end

A reverse proxy buffers the event stream. Turn buffering off for sealift: [Deployment](deployment.md#reverse-proxy) has the Caddy and Nginx settings.

## Start and preparation

These causes show on the Preparing this instance page, under the item that failed, and in `GET /api/instance`. sealift tries the item again every minute, so a fix outside sealift needs no restart. The log carries the same cause.

### could not reach GitHub to look up Trivy releases

sealift asks `api.github.com` for the pinned Trivy release before it downloads it. The machine has no route to GitHub, a firewall blocks it, or GitHub answers `403` because many users share your outbound address. Open the hosts [Deployment](deployment.md#outbound-access) lists, or set `SEALIFT_GITHUB_TOKEN`.

### trivy asset checksum mismatch

The Trivy archive sealift downloaded does not match the sha256 built into sealift. The message gives both digests. sealift installs nothing and keeps the instance not ready. If the mismatch stays, something between you and GitHub alters the download, or the mirror in `SEALIFT_GITHUB_API` serves other bytes.

### vulnerability database download

Trivy could not download its database from `mirror.gcr.io`, and the volume holds none, so the instance stays not ready. The message ends with Trivy's last line. Open that host.

### could not refresh the vulnerability database

The refresh at start failed while an older database is on the volume. The instance is ready and scans with that database; the warning in `GET /api/instance` gives its date and the cause.

### uv was uploaded under the minimum release age

The uv version the default pip target names is younger than `minReleaseAgeDays`, so sealift refuses to install it, and pip projects cannot run. Set `targets.pip.uv` in the policy file to an older uv, or wait until the release is old enough. [Settings](settings.md#python-target) describes the key.

### tools not ready

The API answers 409 to a new session or analysis while Trivy or its database is missing, and lists which one. Wait until `/healthz` answers 200.

### policy

The policy file holds an unknown key, a value outside its range, or cannot be read. sealift does not start. The log's last line names the file, the key and the rule, such as `policy /etc/sealift/policy.yaml: minReleaseAgeDays must be between 1 and 90, not 120`. Fix the file and start again. [Settings](settings.md#when-the-file-is-refused) lists the keys and their ranges.

### left by an older release

The settings 0.7.0 saved in `private/settings.json` hold a value this release refuses. sealift does not start, and the message names the policy key that replaces it, such as `set minReleaseAgeDays in the policy file to replace it`. Set that key in the policy file and start again.

## Check

### 3 issues, and 3 checks to fix first

Check found entries sealift refuses. Each failed check names its packages or fields with their values:

| Check | Fix |
| --- | --- |
| Exact versions, such as 1 of 2 is a range | Replace the range or tag with the version the project uses today |
| Registry only, such as 1 of 2 off npm | Replace the alias, Git URL or path with a registry version |
| Supported fields, such as 1 field not supported | Remove `overrides`, `resolutions`, `pnpm.overrides` or `pnpm.patchedDependencies` |

A file with no dependency reads The file lists no dependency. Drop a `package.json` with at least one.

The API gives the same answer to a file sent directly:

<!-- run -->
<!-- expect: version must be exact, such as 1.2.3 -->
```sh
printf '{"name":"demo","dependencies":{"express":"^4.17.1"}}' > /tmp/range.json
curl -s -F manifest=@/tmp/range.json http://localhost:8080/api/projects
```

```json
{"detail":"the manifest has entries sealift cannot analyze","errors":[{"field":"dependencies","name":"express","reason":"version must be exact, such as 1.2.3","value":"^4.17.1"}],"status":400,"title":"invalid package.json","type":"about:blank"}
```

### The file is not valid JSON.

The dropped file does not parse. Check that you dropped the `package.json` itself, not a lockfile or another file.

### The file holds JSON, but not an object like a package.json.

The file parses, but holds an array, a string or a number at its top level.

## Analyse

When an analysis stops, the screen reads Analysis stopped, and its block names one of four causes. A pip analysis has three more: problems in the requirements files, a package with no wheel, and no answer from the index. The database and any other cause read as they do for npm.

### A dependency is not on registry.npmjs.org

pnpm stopped on a version or a package the registry does not hold (`ERR_PNPM_NO_MATCHING_VERSION` or `ERR_PNPM_FETCH_404` in the log). sealift then asks the registry for each dependency your `package.json` names and lists those it lacks by name and version, such as xlsx 0.20.3. The title names the registry's host, and reads 3 dependencies are not on registry.npmjs.org for several. A retry gives the same answer.

Two actions clear it. **Replace package.json** takes a file that pins a version the registry holds. **Analyse without xlsx** (**Analyse without these 3** for several) starts a new analysis that leaves those dependencies out; your stored `package.json` does not change. The archive of that analysis does not carry them, and Review asks a reason for each before Seal opens.

sealift offers no **Analyse without** in three cases:

- The registry holds every dependency your `package.json` names. A dependency of one of them asks for the missing version: the block names that package, the version or range asked, and the package that asked when pnpm names it. Press **Replace package.json** with a version of the asking package that works.
- More than 10 dependencies, or half or more of them, are missing. The title reads 12 of 20 dependencies are not on registry.npmjs.org: the deployment may read another registry than expected. Check the registry set in [Deployment](deployment.md#outbound-access), then press **Retry**.
- The registry did not answer, or answered past its size or time bound. The block shows pnpm's words, as A pinned version is not on npm.

![Analysis stopped when the registry gave no answer to the check: A pinned version is not on npm, lodash 4.17.99](assets/analysis-failed.png)

### No answer from registry.npmjs.org

A fetch timed out, was refused, or found no host. The title names the host from the message, or reads No answer from the registry. The file is not the cause. Check that sealift reaches the registry, or the mirror set in [Deployment](deployment.md#outbound-access), then press **Retry**.

### The vulnerability database did not download

The scan needs Trivy's database, and its download failed. The file is not the cause. Press **Retry**; when it fails again, see [vulnerability database download](#vulnerability-database-download).

### Any other cause

The block's title is the first line of the tool's message. The log holds the whole message. Fix what it names, then press **Retry**.

### 3 problems in the requirements files

A pip analysis read lines it does not take. The block lists each one with its file, its line, the line as written and the reason, such as `requirements.txt line 3: Django>=4.2,<5: not pinned with ==`. A retry gives the same answer. Fix the files, then press **Replace files**.

### A package has no wheel for the target

The resolver needs a package that publishes no wheel the target installs. The block names the package and its version, then what the index publishes, such as psycopg2 publishes a source distribution only. Pin a version with a wheel, or set another target ([Python projects](python.md#wheels)), then press **Replace files**. A package your files pin shows in Review's red block instead.

### No answer from pypi.org

A fetch to the index timed out or was refused. The title names the host, or reads No answer from the index. Your requirements files passed their checks, so they are not the cause. Check that sealift reaches pypi.org, as [Deployment](deployment.md#outbound-access) lists, then press **Retry**.

### The cause was not recorded

A release before this one kept no cause for a failed analysis. The block names the step it stopped at; the log has what the tools wrote. Press **Retry**.

### fork/exec /usr/local/bin/node: operation not permitted

sealift could not start pnpm as its `tools` user. The container runs with `no-new-privileges`, set by the Compose file or by the Docker daemon for every container, or without the `SETUID` and `SETGID` capabilities. `docker exec <container> grep NoNewPrivs /proc/1/status` must print `0`. [Deployment](deployment.md#compose) has a setup that works.

### An analysis shows Analysis interrupted after a restart

The server was killed while the analysis ran: a crash, or a stop that outlasted the grace period. The session keeps the analysis, marked interrupted, with the log of the steps it reached. Start the analysis again. A normal stop, such as `docker stop` or a compose recreate during an upgrade, ends the running analysis as Analysis stopped instead. Start it again too. An analysis still waiting in the queue is kept as well. Its Analyse step reads Analysis interrupted, then The server restarted before it started. **Start again** queues it with its request, an add's packages and moves included. Some analyses are not kept: one whose status file is damaged, a running one the server could not mark, and any it could not rename because `/data` was not writable at startup. Start those again. A waiting analysis the server could not mark stays hidden until a restart finds `/data` writable.

### A package with known CVEs shows under unchanged

No candidate it could propose has fewer CVEs: the ones that would are too recent, excluded by the Node version, deprecated or fail to resolve. sealift keeps the package at its current version. [How sealift chooses](how-sealift-chooses.md#signals) explains each one.

## Seal

### jobs: sign manifest.json

The export packed the archive but could not sign its manifest. The seal reads Sealing stopped, It stopped while signing the manifest and writing the reports, and offers no file to download. The message after the colon names the cause. Retry once; if it fails again, check the log of the container for the signing key's own message, described under [store: signing key cannot be read](#store-signing-key-cannot-be-read).

### Signed with a key this instance has replaced

Sealed, or a project's page, says Signed with a key this instance has replaced: the key changed after the seal, by `sealift signing-key regenerate`. The import refuses the archive once it trusts the new key. Open Review from the step bar, press **Seal** again, and carry the new files.

### Not signed: sealift 0.4.0 or earlier exported this archive

The archive was exported before signing existed. The import refuses it as unsigned. Export the selection again with this version.

### Could not read manifest.json.sig

Sealed could not read the signature file of an export. The file is missing or damaged in the volume. Export the selection again.

### jobs: the export selects no version and leaves out the current project, so it would pack nothing

The selection keeps every dependency at its current version, so the archive would be empty. Choose at least one new version in the review.

```json
{"detail":"jobs: the export selects no version and leaves out the current project, so it would pack nothing","status":400,"title":"queue export","type":"about:blank"}
```

### invalid export selection

The selection names a version the analysis did not resolve. This happens through the API, not through the review. The answer names each version:

```json
{"detail":"the selection names versions the analysis did not resolve","errors":[{"field":"selection","name":"express@9.9.9","reason":"not a version the analysis resolved"}],"status":400,"title":"invalid export selection","type":"about:blank"}
```

### jobs: downloaded tarball does not match its recorded integrity, possible tampering

A downloaded package does not match the sha512 the registry published. sealift stops and packs nothing. Retry once; if it fails again, a proxy or mirror between sealift and the registry serves altered files. Do not work around it.

### It stopped while downloading and verifying each package.

The export could not download a package. The message and the log name it. A registry or proxy that times out or limits connections is the usual cause: lower [download parallelism](settings.md#download-parallelism), then **Retry**.

## Start

### store: ... must be a directory, not a link

sealift exits at start because `projects/` in its data directory is a symbolic link. sealift opens that folder once and serves the files of an analysis or an export from inside it, so it refuses a link there. Mount the other disk or volume at `projects/` itself, then start sealift again.

### store: signing key cannot be read

sealift stops at start, naming the file, when `private/signing-key.pem` exists in the data volume and cannot be read, is not a regular file, is not a PEM private key or is not an Ed25519 key. The messages read `store: signing key <path> cannot be read`, `store: signing key <path> is not a regular file`, `store: signing key <path> is not a PEM private key` and `store: signing key <path> is not an Ed25519 key`. sealift never replaces the file by itself, because a silent new key would make the import side refuse every archive.

For `cannot be read`, the key is usually intact and the file's owner or mode is wrong, as after a volume restored or copied by another user. Stop sealift, then give `private/signing-key.pem` to the user the image runs as, `app` (uid 10000), with mode 0600 inside `private/` at mode 0700 (`chown 10000:10000` and `chmod 0600`), and start again. Do not remove the file: it is the only copy of the private key.

For `is not a regular file`, a link, a directory or a device sits at the key's name. Put the key file itself there.

A key damaged while sealift runs does not stop it. `/healthz` answers 503 with `signing-key` among the items not ready, and every export fails before its first download, with the same message on screen. Fix the file as below; sealift reads it again when it changes.

For `is not a PEM private key` or `is not an Ed25519 key`, the file is damaged or foreign. Restore it from a backup of the volume. When there is none, remove `private/signing-key.pem` by hand and start again: sealift generates a new key, and you carry its public key to the import side before the next crossing. [Deployment](deployment.md#the-key-the-import-trusts) covers a lost volume.

## Sign-in to the import service

### 403 Forbidden at sign-in

A `403` before the **Archives** screen comes from the chain that signs users in: the proxy in front of the cluster when there is one, the ingress controller, oauth2-proxy and Keycloak. Its cause sits in your environment, and the moment it shows tells where to look. Read the access log's status and timing before you change a setting.

- Shown before any sign-in page, in a private window too: the request never reached the sign-in page. Read the ingress controller's log at the time of the `403` first, then oauth2-proxy's log. A sign-in subrequest sent to a wrong address, path or port, or a sign-in host that the cluster cannot reach, ends there. With [a proxy outside the cluster](runbook.md#sign-in-at-a-proxy-outside-the-cluster), read its error log first.
- Shown after you typed your credentials on Keycloak's page: oauth2-proxy or Keycloak refused the account. Read oauth2-proxy's log: its `email_domains` setting (`--email-domain`) does not admit the account's address, or the token carries no email. Otherwise check the Keycloak client: its valid redirect URIs, and whether it is enabled. Moving sign-in to a proxy outside the cluster does not change this case.

The service itself answers `403` with `User refused` when the token's `preferred_username` cannot name a user folder: 1 to 58 lower case letters, digits, dots and hyphens. That answer comes after sign-in. Ask the administrators for a user name that fits.

## Import

These messages come from `sealift import` (exit code 3 for a refusal, 2 for a settings error) and from the import service, which shows a refusal as the cause on the import's page. Nothing was published in any of them. The service also checks each signature when it lists your folder, so the home marks such an archive Refused before anyone presses Import, with a shorter reason: `signed with a key this side does not trust`, `its signature does not match its manifest` or `its manifest.json.sig cannot be read`. [Archive format](dev/archive-format.md#what-sealift-import-checks) describes the check order.

### the archive is unsigned

The full reason reads `the archive is unsigned: manifest.json.sig is missing beside the manifest. Export it again with sealift 0.6.0 or later and carry the archive, manifest.json and manifest.json.sig together`. Either the signature file did not cross with the archive, or sealift 0.4.0 or earlier exported the archive. Carry `manifest.json.sig` beside the manifest, or export again. With `-signature`, the name in the message is the file you passed. In the service, an archive without the signature in its folder is listed as Cannot be imported, with `no manifest.json.sig in its folder`.

### manifest.json.sig is not a signature this import reads

The reason ends with the first rule the file breaks: it is larger than 4096 bytes, it is not a JSON object, its algorithm is not ed25519, its `publicKeySha256` is not 64 lowercase hex digits, or its signature is not base64 of exactly 64 bytes. The file was cut, edited or replaced by another file in transit. Carry `manifest.json.sig` again from the connected side.

### the manifest is signed by another key

The full reason reads `the manifest is signed by another key, public key sha256 <named>; this import trusts <trusted>. If the connected side regenerated its key, carry its new public key here; otherwise export the archive again`. The two values are the sha256 of the key that signed and of the key the import trusts. Compare the first with the Public key sha256 on the connected side's Instance page. When they are equal, someone ran `sealift signing-key regenerate` on the connected side: carry its new public key to the file `publicKeyFile` names, and start the import again. When they differ, this archive came from another sealift: do not import it.

### the signature does not match the manifest

The full reason reads `the signature does not match the manifest: manifest.json or manifest.json.sig changed after the export. Carry both again from the connected side`. The signature names the trusted key, and the check fails: a byte of the manifest or of the signature changed after the export. Do not edit either file. Carry both again, and check them with the sha256 you keep from the connected side.

### formatVersion is missing, or is not 2 or 3

The signature verified, but the manifest names no format, or a format this import does not read: 2 for npm, 3 for pip. Export the selection again with a sealift of the same release as the import.

### MinIO could not list packages/pip/

Choose an archive shows `MinIO could not list packages/pip/: ` followed by MinIO's reason, and still lists `packages/npm/`. The import service's MinIO user has a policy that covers `packages/npm/` alone, as before sealift imported Python packages. Ask the administrators to extend it as [the request](admin-request.md#minio) gives it; nothing else changes.

### the settings name no pip repository

The archive is a pip archive and the settings file has no `nexus.pip` section, so the import refuses it before reading it. Set `nexus.pip.repository` to the pypi hosted repository, or `nexus.pipRepository` in the chart's values, and start the import again.

### publicKeyFile is required, or cannot be read

The import and the service start only with a trusted key. They exit with code 2 and one line naming the field when `publicKeyFile` is absent from the settings file (`publicKeyFile is required`), the file does not exist or cannot be read, is larger than 4096 bytes, or does not hold exactly one Ed25519 `PUBLIC KEY` PEM block (`publicKeyFile is not one Ed25519 PUBLIC KEY PEM block: ...`, ending with the problem). Download the key again from the connected side's Instance page, or take it from `GET /api/signing-key`, and save the whole block, `-----BEGIN PUBLIC KEY-----` to `-----END PUBLIC KEY-----`, in the file. LF and CRLF line endings both work.

### cannot be read: permission denied for uid 10000 gid 2000

The import and the service exit with code 2 when the settings file, or a file it names, is closed to the user they run as. The line starts with the field, such as `nexus.passwordFile`, or with `settings file` for the settings file itself. The uid and gid are the process's own: the image runs as uid 10000 in group 2000. The file often reads fine for the operator who wrote it, as a file saved with mode 0600 does. Give the folder mounted at `/import` and its files to group 2000, then start again:

```sh
sudo chown -R root:2000 import
sudo chmod 750 import
sudo chmod 640 import/*
```

On Kubernetes, the chart mounts the Secret with mode 0440 for group 2000. A values file that changes `podSecurityContext` must keep `fsGroup: 2000`.

### cannot be read: it is a directory

A directory sits where the settings expect a file. Docker creates an empty directory when a bind mount names a file that does not exist on the host, so the file was missing when the container first started. Stop the container, remove the directory on the host, copy the file to that path, and start again.

### signatureKeyFile is an unknown field

A settings file written for 0.4 still holds `signatureKeyFile`. Remove the line and add `publicKeyFile`, as [The air gap](air-gap.md#the-import) shows.

## A failed import

The import page shows one block per cause, under the count of packages not in Nexus. Each block's Retry sends that cause's packages alone. The packages already in Nexus stay there, and the archive stays in MinIO until every package is in. [Importing](importing.md#the-causes-of-a-failed-import) shows the page.

### No answer from Nexus

Nexus closed the connection or sent no answer for these packages. The service waits up to 5 minutes for Nexus to start answering. Check that Nexus is up and reachable from the service, then retry: nothing else needs to change.

### Too large for Nexus

Nexus answered 413 to the upload. The block gives the file's size and, when a smaller file went through in an earlier or later attempt, the size of the largest one, so the limit sits between the two. Press **Copy request** and send it to Nexus's administrators: the limit sits in Nexus or in the proxy in front of it. Retry once they raise it.

### Nexus refused it

Nexus answered another status, such as 401, 403 or 500. The status sits in the block, and Nexus's own words in the log, shown as text. A 401 or 403 means the import account lacks a privilege on the repository: ask the administrators to check it. A 5xx is Nexus's own failure. Retry once it is fixed.

### Another file under the same version

Nexus holds this name and version with another sha512, and sealift never overwrites a version. **Compare the two sha512** sets the archive's beside Nexus's. Under Nexus's copy, `Uploaded` gives the day Nexus received it and, when Nexus tells the import account, who uploaded it. Nexus may withhold the uploader from an import account with few privileges. For a scoped npm package such as `@babel/code-frame`, the service asks Nexus by its group, `babel`, and its name, `code-frame`. When the copy in Nexus is the wrong one, remove it there (**Copy its path** gives its path), then retry. When it is the right one, the archive is not: export it again.

### Could not read the archive from MinIO

MinIO did not give the archive's bytes, or stopped partway. Retry: the retry reads the archive again. If it fails again, check that the archive is still in your folder, unchanged.

### Stopped before it was published

The service stopped, restarted or took a cancel before these packages were published. Retry: nothing needs to change.

### Not the package the manifest names

The archive does not hold what its signed manifest names for these packages, so a retry reads the same wrong files. Bring the archive again from the connected side, upload it with its manifest and its signature, and start a new import.

### Failed on this side

A file of the service or its Nexus client failed, such as a full data volume. Retry once. If it fails the same way, ask the contact the page names to check the service's data volume and settings file.

### Not in Nexus

sealift 0.4.0 or earlier recorded this package with no cause. Read the reason the block shows, fix what it names, and retry.

## Reporting a problem

When none of this helps, open an issue with the sealift version (in `summary.md`, or the image tag), the target platform, the message on screen, and the log from **Show the log**. Remove any private package name first. The private signing key never appears in the log, and no one needs to send it.
