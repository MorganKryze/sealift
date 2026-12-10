# Runbook

This page takes both sides of sealift from nothing to a first import, using this page alone. The connected side runs from one Compose file. The air-gapped side runs from a Helm chart that Argo CD installs from Harbor, with values kept in your own Git repository. The page ends on a checklist whose last step imports a real archive and installs its packages from Nexus.

The page has no address, hostname, certificate or credential of your site. Every value it cannot know is written `<name>` and listed once in [the drop-in values](#the-drop-in-values). Replace them all before you start.

For the chart's values and notes, read [Helm chart](helm.md). To ask the administrators for what the install needs, forward [Request to the administrators](admin-request.md).

## Who configures what

| Who | What |
| --- | --- |
| The chart | The import service, its `/data` storage, its NetworkPolicy and its Ingress |
| Your team | ingress-nginx, oauth2-proxy and the Keycloak client: [the ingress and sign-in values](#the-ingress-and-sign-in-values) are written for them to paste |
| The administrators | The Nexus, MinIO and Keycloak accounts, the namespace, the hostname and its certificate, the Harbor project |
| You | The Secret, the values repository, the Argo CD files, the checklist |

The proof of concept shares four things with Package Pusher: the users' MinIO buckets, the Nexus npm repository (and the pypi one for Python packages), the Keycloak realm and the ingress controller. It shares nothing else. It takes a hostname of its own, a Keycloak client of its own and a cookie name of its own, and it changes none of Package Pusher's settings or its repository's rules.

Package Pusher takes the first object under `packages/npm/` or `packages/pip/` in a user's bucket and deletes it, even after a failed publish. Tell users not to start a Package Pusher publish on a folder that holds a sealift archive. An archive exported by v0.6.0 or later no longer passes Package Pusher's check.

## The drop-in values

Each value below is found once and used in every place the table names. The chart refuses to render while a `<name>` is left in any string value, and the error names the key. `charts/sealift-import/values-example.yaml` holds the ones that have no default. A name that only appears in a command, such as `<other-namespace>`, is not checked: read your commands before you run them.

| Name | Provided by | Goes to | Secret |
| --- | --- | --- | --- |
| `<namespace>` | Administrators | Application `destination.namespace`, every `kubectl -n` | no |
| `<import-host>` | Administrators | `ingress.host`, the oauth2-proxy redirect URL, the Keycloak client's redirect URI and web origin | no |
| `<keycloak-realm-url>` | Administrators | `keycloak.realmUrl`, the oauth2-proxy issuer | no |
| `<keycloak-client-id>` | Administrators | `keycloak.clientId`, the oauth2-proxy client id, the token's audience | no |
| `<keycloak-client-secret>` | Administrators | oauth2-proxy `OAUTH2_PROXY_CLIENT_SECRET`, in a Secret of the team | yes |
| `<cookie-name>` | Your team | oauth2-proxy `--cookie-name`, one name of the import's own | no |
| `<cookie-secret>` | Your team | oauth2-proxy `OAUTH2_PROXY_COOKIE_SECRET`, in a Secret of the team | yes |
| `<oauth2-proxy-auth-url>` | Your team | `ingress.auth.url` | no |
| `<oauth2-proxy-signin-url>` | Your team | `ingress.auth.signin` | no |
| `<oauth2-proxy-service>`, `<oauth2-proxy-namespace>`, `<oauth2-proxy-port>` | Your team | the `/oauth2/` route and `<oauth2-proxy-auth-url>` | no |
| `<ingress-namespace>` | Administrators | `networkPolicy.ingressNamespace` | no |
| `<auth-host>` | Your team | with [a proxy outside the cluster](#sign-in-at-a-proxy-outside-the-cluster): the shared oauth2-proxy's host, in the sign-in subrequest's `Host`, the `error_page 401` address and a server block of the front | no |
| `<cluster-ingress-http>`, `<cluster-ingress-https>` | Administrators | with a proxy outside the cluster: the address and port of the cluster's ingress controller over HTTP and HTTPS, as the front reaches it | no |
| `<front-ca-path>` | Administrators | with a proxy outside the cluster: the path of `ca.pem` on the front, in `proxy_ssl_trusted_certificate` | no |
| `<base-domain>` | Administrators | with a proxy outside the cluster: the domain that `<import-host>` and `<auth-host>` both end in, in oauth2-proxy's `--cookie-domain` and `--whitelist-domain` | no |
| `<other-namespace>` | You | the network policy check of the checklist, any namespace besides `<namespace>` and `<ingress-namespace>` | no |
| `<nexus-url>` | Administrators | `nexus.url` | no |
| `<nexus-repository>` | Administrators | `nexus.repository` | no |
| `<nexus-user>` | Administrators | `nexus.user` | no |
| Nexus password | Administrators | Secret key `nexus-password` | yes |
| `<nexus-pypi-repository>` | Administrators | `nexus.pipRepository` | no |
| `<nexus-pip-user>` | Administrators | `nexus.pipUser`, when the pypi role is on a second user | no |
| Nexus pip password | Administrators | Secret key `nexus-pip-password`, when `nexus.pipUser` is set | yes |
| `<minio-url>` | Administrators | `minio.url` | no |
| MinIO access key and secret key | Administrators | Secret keys `minio-access-key` and `minio-secret-key` | yes |
| `<secret-name>` | You | `secret.name`, the name in `kubectl create secret` | no |
| `<pull-secret>` | You | `imagePullSecrets`, the name in `kubectl create secret` for a Harbor pull credential | no |
| `<import-tls-secret>` | Administrators | `ingress.tls.secretName`, the name in `kubectl create secret tls`, the `/oauth2` Ingress's `secretName` | no |
| `<test-repository>` | Administrators | the probe's hosted npm repository in [the `latest` tag](#the-latest-tag) check, a repository other than the shared one, in no group | no |
| `<probe-user>` | Administrators | the account that uploads the probe, never the import's user | no |
| Probe password | Administrators | the prompt of `curl` in the same check | yes |
| `<public-key-pem>` | The connected side | `publicKey.pem`, from sealift's Instance page | no |
| `<ca-pem>` | Administrators | `ca.pem`, one file for every internal certificate authority | no |
| `<storage-class>` | Administrators | `persistence.storageClass`, empty for the cluster default | no |
| `<harbor-host>`, `<harbor-project>` | Administrators | `image.repository`, the Application's `repoURL`, the Argo CD repository Secret | no |
| Harbor robot accounts | Administrators | `docker login` and `helm registry login` for pushing, `imagePullSecrets` and the Argo CD repository Secret for pulling | yes |
| `<values-repo-url>`, `<values-path>` | You | the Application's second source | no |
| `SEALIFT_PORT`, `SEALIFT_IMAGE` | You | `deploy/connected/.env`, the connected side's port and image | no |

No value of the chart holds a credential. The three Secret keys are created by hand in [the Secret](#the-secret). The values repository is public to everyone who reads the cluster's Git, so it holds addresses, the public key and the CA certificate, which are public on the air-gapped network, and nothing else.

Whoever can write to that repository can change what the service trusts and where it sends its credentials. Restrict writes to a few people, and let changes reach `main` only through a review. These keys need a second look at every sync, since each one moves trust or reach: `publicKey`, `ca`, `keycloak.*`, `token.header`, `nexus.url`, `minio.url`, `image.*`, `ingress.annotations` and `networkPolicy.*`. After any change to `publicKey`, redo step 7 of [the checklist](#the-checklist) and compare the fingerprint again.

The Keycloak, Nexus and MinIO addresses are `https://` URLs. The chart refuses `http://` for `keycloak.realmUrl` and `keycloak.keySetUrl` and names the key. It accepts `http://` for `nexus.url` and `minio.url`, so only you keep them on https: over `http://` the Nexus password and every archive cross the network in the clear.

## Prerequisites

| Need | Version |
| --- | --- |
| Kubernetes | 1.25 or later (the chart's `kubeVersion`) |
| Helm | 3.22 or 4.3, to pull and push the chart. CI renders the chart with 3.22.1, the major Argo CD embeds, and with 4.3.1 |
| Argo CD | a release that reads OCI Helm repositories and two sources |
| ingress-nginx | the cluster's controller; its annotations below are not proven in the lab |
| oauth2-proxy | 7.15.5 ran in the lab |
| Docker | on the connected host and on the host that pushes to Harbor |
| Nexus | 3.96.5 ran in the lab |
| A network plugin that enforces NetworkPolicy | the checklist checks it |

The copy of the image that crosses is `linux/amd64` only, and the chart schedules the pod on `kubernetes.io/arch: amd64` nodes.

## The connected side

Copy `deploy/connected/compose.yaml` and `deploy/connected/.env.example` from the repository at the release tag into one folder. Rename the example to `.env`.

1. Set `SEALIFT_PORT` in `.env` when 8080 is taken, and `SEALIFT_IMAGE` to the release you carry. The Compose file keeps a volume named `sealift-data` that exists already, such as the one of a `docker run` install, and does not create one. Create it, then start the collection role:

   <!-- illustrative -->
   ```sh
   docker volume create sealift-data
   docker compose up -d
   docker compose ps
   ```

   `docker volume create` prints `sealift-data`, also when the volume exists, and changes nothing then. Without it, `docker compose up` stops with `external volume "sealift-data" not found`. On its first start, sealift downloads the pinned Trivy, its database, pnpm and uv by itself, and the service shows `healthy` once they are in place: in the lab, at commit 8f5f3df, 20 seconds after the start on an empty volume. Until then `docker compose ps` shows `health: starting`, and `/healthz` names what is missing. It binds `127.0.0.1` only, since sealift has no login. Reach it by an SSH tunnel or through a proxy that authenticates, as [Deployment](deployment.md#access) says.
2. To set the targets, the minimum release age or the brand, copy `compose.policy.yaml` and the `policy/` folder from `deploy/connected/` beside the Compose file, edit `policy/policy.yaml`, and run `docker compose -f compose.yaml -f compose.policy.yaml up -d`, which recreates the service with the policy. [Settings](settings.md) lists the keys. Then open the page: [Getting started](getting-started.md) walks through the first archive.
3. Open **Settings**, press **Download** in the signing key section and keep the file as `public-key.pem`. Read the `Public key sha256` next to it and write it down. This is the file that goes into the values and the value that the air-gapped side must show. Send the fingerprint by [another channel](#values-that-cross-by-another-channel).
4. Export an archive as [Workflow](workflow.md) describes, or a Python project's archive through the API as [the API](dev/api.md#pip-exports) shows. Record the archive's sha256 on this side, before the key:

   <!-- illustrative -->
   ```sh
   shasum -a 256 packages_npm.tar.gz manifest.json manifest.json.sig
   ```

   A Python archive is `packages_pip.tar.gz`.
5. Carry three files: the archive (`packages_npm.tar.gz` or `packages_pip.tar.gz`), `manifest.json` and `manifest.json.sig`. npm archives go to `packages/npm/<folder>/` in the user's bucket, Python archives to `packages/pip/<folder>/`. Send the archive's sha256 by [another channel](#values-that-cross-by-another-channel), and check the three files against it on the kiosk.

The volume `sealift-data` holds the private signing key. A lost volume means a new key, and the air-gapped side then refuses every archive until it holds the new public key. [Deployment](deployment.md#the-key-the-import-trusts) says how to restore a key from a backup.

## Values that cross by another channel

Five values prove that what arrives is what left: the public key and its `Public key sha256`, the archive's sha256, the importer's amd64 manifest digest, and the sha256 of the chart tgz and of the importer's image tar. Send them by a channel that is neither the kiosk nor the USB key: a ticket, a call, a printed sheet. A copy that crosses on the key proves nothing, since whoever swaps a file swaps the value beside it. Every comparison below uses the copy you received by that channel: the key's fingerprint at step 7 of [the checklist](#the-checklist), the archive's sha256 in `Expected sha256 (optional)`, and the two sha256 lines at the Harbor step.

## From GHCR through the key into Harbor

Everything before the key happens on the connected side. Nothing here was run end to end before the first install: it is the first run of this path, and the checks below are its test. The image that crosses is the importer, `ghcr.io/morgankryze/sealift-import`; the exporter `ghcr.io/morgankryze/sealift` stays on the connected side. `0.12.0` is the release without its `v`, such as `1.2.3`.

1. Pull the importer for `linux/amd64` and record the digest of its amd64 manifest:

   <!-- illustrative -->
   ```sh
   docker pull --platform linux/amd64 ghcr.io/morgankryze/sealift-import:0.12.0
   docker buildx imagetools inspect ghcr.io/morgankryze/sealift-import:0.12.0
   ```

   Write down the digest on the `Platform: linux/amd64` line. Docker Desktop keeps every platform it pulled under one tag, so `docker image inspect` on a Mac can print `arm64` even after this pull: the save below picks the platform.
2. Save the amd64 importer alone, pull the chart, and check what the tar holds:

   <!-- illustrative -->
   ```sh
   docker save --platform linux/amd64 ghcr.io/morgankryze/sealift-import:0.12.0 -o sealift-import-0.12.0.image.tar
   helm pull oci://ghcr.io/morgankryze/charts/sealift-import --version 0.12.0
   tar -xOf sealift-import-0.12.0.image.tar index.json
   shasum -a 256 sealift-import-0.12.0.tgz sealift-import-0.12.0.image.tar
   ```

   `index.json` must name the amd64 digest of step 1 and no other platform. A second entry without a platform is that image's build attestation. A save without `--platform` writes every platform present, about twice the size. `--platform` needs Docker 28 or later.

   The first push of a new package to GHCR can leave it private. The first push to `main` that carries the importer creates the package `ghcr.io/morgankryze/sealift-import`. The maintainer makes it public on GitHub right after that push, before any tag: the tag run checks the version with a pull that has no login, so a private package fails that check and the chart does not publish. The first release that publishes the chart `sealift-import` creates the package `ghcr.io/morgankryze/charts/sealift-import`, and GHCR can make a new package private. If the pull is refused, check on GitHub that the package is public, or run `helm registry login ghcr.io` first. An Argo CD that reads GHCR directly needs the package public as well.
3. Carry the two files through the key and send the recorded values by [another channel](#values-that-cross-by-another-channel). No other image crosses: oauth2-proxy and ingress-nginx are your team's.
4. On the air-gapped side, check before you push anything. Both sha256 lines must match the values you received by the other channel:

   <!-- illustrative -->
   ```sh
   shasum -a 256 sealift-import-0.12.0.tgz sealift-import-0.12.0.image.tar
   docker load -i sealift-import-0.12.0.image.tar
   docker image inspect --format '{{.Architecture}}' ghcr.io/morgankryze/sealift-import:0.12.0
   ```

   The architecture must be `amd64`. The two sha256 lines prove the files; the id depends on the host's image store, so it is not compared. Stop on any difference.
5. Push the importer into `<harbor-host>/<harbor-project>/sealift-import` and the chart into a path apart, so that an image and a chart never overwrite each other:

   <!-- illustrative -->
   ```sh
   docker login <harbor-host>
   docker tag ghcr.io/morgankryze/sealift-import:0.12.0 <harbor-host>/<harbor-project>/sealift-import:0.12.0
   docker push <harbor-host>/<harbor-project>/sealift-import:0.12.0
   helm registry login <harbor-host>
   helm push sealift-import-0.12.0.tgz oci://<harbor-host>/<harbor-project>/charts
   ```

   Use the robot account that pushes. When Harbor's certificate comes from an internal authority, give `helm` its file with `--ca-file`, and install the authority for Docker as Docker's documentation says.

The chart's `image.repository` then names `<harbor-host>/<harbor-project>/sealift-import`, as [the values in Git](#the-values-in-git) show.

## The Secret

The chart never creates a Secret. Create it in the namespace by hand, from files that hold one value each, three or four, and that you delete afterwards, so no value reaches your shell history or a log. Run these lines in bash (`read -rs -p` behaves differently in zsh and would write an empty file there); `read -rs` prompts for a value without echoing it. Write each file readable by you alone:

<!-- illustrative -->
```sh
umask 077
read -rs -p 'Nexus password: ' v; printf '%s' "$v" > nexus-password; echo
read -rs -p 'MinIO access key: ' v; printf '%s' "$v" > minio-access-key; echo
read -rs -p 'MinIO secret key: ' v; printf '%s' "$v" > minio-secret-key; echo
unset v
kubectl create namespace <namespace>
kubectl -n <namespace> create secret generic <secret-name> \
  --from-file=nexus-password=./nexus-password \
  --from-file=minio-access-key=./minio-access-key \
  --from-file=minio-secret-key=./minio-secret-key
rm nexus-password minio-access-key minio-secret-key
```

With `nexus.pipUser` set, the Secret holds a fourth key. Run these lines in place of the `kubectl create secret` and `rm` lines above:

<!-- illustrative -->
```sh
umask 077
read -rs -p 'Nexus pip password: ' v; printf '%s' "$v" > nexus-pip-password; echo
unset v
kubectl -n <namespace> create secret generic <secret-name> \
  --from-file=nexus-password=./nexus-password \
  --from-file=nexus-pip-password=./nexus-pip-password \
  --from-file=minio-access-key=./minio-access-key \
  --from-file=minio-secret-key=./minio-secret-key
rm nexus-password nexus-pip-password minio-access-key minio-secret-key
```

The key names are fixed. When Harbor needs a pull credential, create it as well, from a Docker config file of the pull robot that you delete afterwards, and name it in `imagePullSecrets`:

<!-- illustrative -->
```sh
kubectl -n <namespace> create secret generic <pull-secret> \
  --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson=./docker-config.json
```

A plain Secret is base64. Anyone who can read Secrets in the namespace can read these keys, so ask the administrators to restrict that right. Three more Secrets need the same restriction: the pull Secret, the TLS Secret `<import-tls-secret>` in `<namespace>`, and its copy in `<oauth2-proxy-namespace>`, which holds the same private key a second time. oauth2-proxy's own Secret, with the client secret and the cookie secret, belongs to your team.

## The certificate

The import's Ingress serves `<import-host>` over TLS from a Secret of type `kubernetes.io/tls` in `<namespace>`. The chart never creates it. Ask the administrators for the certificate and its key (the [request](admin-request.md) asks for them), then create the Secret from two files that you delete afterwards:

<!-- illustrative -->
```sh
kubectl -n <namespace> create secret tls <import-tls-secret> \
  --cert=./import-host.crt --key=./import-host.key
```

The values name it in `ingress.tls.secretName`. Without that key, the Ingress asks for a Secret named `sealift-tls`. The certificate file holds the full chain, the host's certificate first.

The `/oauth2` Ingress of [the route of `/oauth2/`](#the-route-of-oauth2) names `<import-tls-secret>` as its `secretName`. An Ingress reads a Secret from its own namespace only, so create the same Secret in `<oauth2-proxy-namespace>`, with the same command and `-n <oauth2-proxy-namespace>`.

A controller that serves a default certificate for `<import-host>` is the alternative. Set `ingress.tls.enabled: false`, so that the Ingress has no `tls` block, remove `ingress.tls.secretName` from the values, drop the `tls` block of the `/oauth2` Ingress, and add `nginx.ingress.kubernetes.io/force-ssl-redirect: "true"` to `ingress.annotations`, since ingress-nginx redirects to HTTPS on its own only for an Ingress with a `tls` block. The install notes then print an `http://` address: open it as `https://`.

## The values in Git

Create `<values-path>/values.yaml` in `<values-repo-url>`. It starts from `charts/sealift-import/values-example.yaml`, which is also inside the chart:

<!-- illustrative -->
```yaml
image:
  repository: <harbor-host>/<harbor-project>/sealift-import
imagePullSecrets:
  - name: <pull-secret>
nexus:
  url: <nexus-url>
  repository: <nexus-repository>
  user: <nexus-user>
  pipRepository: <nexus-pypi-repository>
  pipUser: <nexus-pip-user>
keycloak:
  realmUrl: <keycloak-realm-url>
  clientId: <keycloak-client-id>
minio:
  url: <minio-url>
secret:
  name: <secret-name>
publicKey:
  pem: |
    <public-key-pem>
ca:
  pem: |
    <ca-pem>
persistence:
  storageClass: <storage-class>
ingress:
  className: nginx
  host: <import-host>
  tls:
    secretName: <import-tls-secret>
  auth:
    url: <oauth2-proxy-auth-url>
    signin: <oauth2-proxy-signin-url>
networkPolicy:
  ingressNamespace: <ingress-namespace>
```

Replace every `<name>` by the value in the table, and delete a block you do not need (`imagePullSecrets` for a public image, `ca` for public certificates, `storageClass` for the default). The values file holds no credential. `keycloak.realmUrl` must equal the `iss` claim of the tokens, and `keycloak.clientId` the `aud` claim. When the realm answers to the service at an address other than the one it writes in `iss`, set `keycloak.issuer` and `keycloak.keySetUrl` as well.

When several internal authorities sign Nexus, MinIO and Keycloak, build one file with `cat nexus-ca.pem minio-ca.pem keycloak-ca.pem > ca.pem` and give that file as `ca.pem`. The service trusts it besides the system roots.

## The ingress and sign-in values

The chart's Ingress carries three annotations from the values: `auth-url`, `auth-signin` and `auth-response-headers`, the last one from `token.header`. The rest of ingress-nginx and oauth2-proxy belongs to your team. This section gives the values to paste. When an nginx in front of the cluster signs users in, `ingress.auth.enabled: false` removes the three annotations, and [sign-in at a proxy outside the cluster](#sign-in-at-a-proxy-outside-the-cluster) replaces the three sections that follow.

What the lab proved: the oauth2-proxy settings below, which ran in `lab/compose.yaml`, and the path of the header, which ran at commit 4ca9743 with the service reading `X-Auth-Request-Access-Token` behind the lab's nginx. In that run, a request through the gateway with a forged value in both `X-Auth-Request-Access-Token` and `X-Access-Token` answered for the signed-in user, and a request straight to the service with no token answered 401 with the check `absent`.

What the lab did not prove: every ingress-nginx annotation below. They come from ingress-nginx's documentation. The first install on the cluster is their first run, and the checklist is their test.

### Annotations on the import's Ingress

| Annotation, under `nginx.ingress.kubernetes.io/` | Value | Where | Proven in the lab |
| --- | --- | --- | --- |
| `auth-url` | `http://<oauth2-proxy-service>.<oauth2-proxy-namespace>.svc.cluster.local:<oauth2-proxy-port>/oauth2/auth` | `ingress.auth.url` | not proven in the lab |
| `auth-signin` | `https://<import-host>/oauth2/start?rd=$scheme://$host$escaped_request_uri` | `ingress.auth.signin` | not proven in the lab |
| `auth-response-headers` | `X-Auth-Request-Access-Token` | set by the chart from `token.header` | not proven in the lab |
| `auth-always-set-cookie` | `"true"` | `ingress.annotations` | not proven in the lab |
| `proxy-buffer-size` | `16k` | `ingress.annotations` | not proven in the lab |

`auth-always-set-cookie` hands the refreshed session cookie to the browser on every answer, including a 4xx or 5xx one, which ingress-nginx drops by default. Without it, oauth2-proxy renews the session on every request. The 16k buffer holds oauth2-proxy's answer, which carries a session cookie of about 3.3 KiB next to the token headers: with the default 4k buffer, a request a minute after sign-in failed in the lab's nginx with `upstream sent too big header`.

Put both in `ingress.annotations`:

<!-- illustrative -->
```yaml
ingress:
  annotations:
    nginx.ingress.kubernetes.io/proxy-buffer-size: 16k
    nginx.ingress.kubernetes.io/auth-always-set-cookie: "true"
```

A fallback exists for a controller that lacks `auth-always-set-cookie`, and only where your team allows snippet annotations. ingress-nginx refuses them by default since controller 1.9, and its admission webhook then rejects the whole Ingress. Replace the second line with this one, which does by hand what `auth-always-set-cookie` does:

<!-- illustrative -->
```yaml
    nginx.ingress.kubernetes.io/configuration-snippet: |
      auth_request_set $auth_cookie $upstream_http_set_cookie;
      add_header Set-Cookie $auth_cookie always;
```

While sign-in is on, the chart refuses to render an Ingress with an empty `auth-url` or `auth-signin`, and the chart's three sign-in annotations win over a same-named annotation in `ingress.annotations`.

### The route of `/oauth2/`

oauth2-proxy answers on the import's host, so the cookie belongs to that host. Your team adds an Ingress for `/oauth2` on `<import-host>`, in oauth2-proxy's namespace. Its shape, not proven in the lab:

<!-- illustrative -->
```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: <oauth2-proxy-service>-import
  namespace: <oauth2-proxy-namespace>
spec:
  ingressClassName: nginx
  tls:
    - hosts: [<import-host>]
      secretName: <import-tls-secret>
  rules:
    - host: <import-host>
      http:
        paths:
          - path: /oauth2
            pathType: Prefix
            backend:
              service:
                name: <oauth2-proxy-service>
                port:
                  number: <oauth2-proxy-port>
```

The Secret `<import-tls-secret>` must exist in `<oauth2-proxy-namespace>`: [the certificate](#the-certificate) shows the command. It holds the TLS private key a second time, so restrict who reads Secrets there too.

### The oauth2-proxy settings

These ran in the lab, except the values that differ on a cluster (the cookie name, the secure cookie and the hostnames). Pass the two secrets by environment variable from a Secret of your team, never as an argument:

<!-- illustrative -->
```sh
--provider=keycloak-oidc
--client-id=<keycloak-client-id>
--oidc-issuer-url=<keycloak-realm-url>
--redirect-url=https://<import-host>/oauth2/callback
--whitelist-domain=<import-host>
--code-challenge-method=S256
--reverse-proxy=true
--set-xauthrequest=true
--pass-access-token=true
--cookie-refresh=1m
--cookie-name=<cookie-name>
--cookie-secure=true
--upstream=static://202
--email-domain=*
```

`OAUTH2_PROXY_CLIENT_SECRET` holds `<keycloak-client-secret>` and `OAUTH2_PROXY_COOKIE_SECRET` holds `<cookie-secret>`. In the lab, Keycloak writes `iss` as the browser's address while the service fetches keys at another, so the lab skips OIDC discovery and names each endpoint. On a cluster where the issuer address works from inside, discovery stays on.

`--pass-access-token` and `--set-xauthrequest` make the token header exist. `--cookie-refresh=1m` renews the access token before Keycloak's 5-minute lifetime ends. A session lasts as long as the refresh works.

If your team reuses an oauth2-proxy instance of another application, these settings change that application's behaviour: the access token is passed to every upstream, the `X-Auth-Request` headers are set, the session is refreshed every minute, the cookie name is shared, and the client and redirect URL belong to the import. Run an instance of the import's own.

### Sign-in at a proxy outside the cluster

Some platforms run an nginx in front of the cluster that already signs users in for another application, with `auth_request` and a shared oauth2-proxy. The import can sit behind the same front. With `ingress.auth.enabled: false`, the chart renders its Ingress with no sign-in annotation, the nginx in front signs users in, and the service still checks every token in `token.header` against the realm's keys. The three sections above do not apply in this layout: no annotation, no `/oauth2/` route on `<import-host>`, no oauth2-proxy of the import's own.

Start from [the values in Git](#the-values-in-git), replace its `auth` block, and remove `auth-always-set-cookie` from `ingress.annotations`, since the proxy in front passes the cookie:

<!-- illustrative -->
```yaml
ingress:
  className: nginx
  host: <import-host>
  tls:
    secretName: <import-tls-secret>
  auth:
    enabled: false
```

Only the boolean `false` turns sign-in off. Write it unquoted: the chart refuses `"false"` with `ingress.auth.enabled must be true or false`, and a deleted or empty `enabled` keeps sign-in on. Leave `ingress.auth.url` and `ingress.auth.signin` out: a value left there is refused with `ingress.auth.url must be empty while ingress.auth.enabled is false`, or the same words for `ingress.auth.signin`.

The nginx in front needs this shape in the server block of `<import-host>`. The sign-in subrequest goes to the cluster's ingress over HTTP, with `Host` set to the sign-in host, and a user who is not signed in is sent to oauth2-proxy's start page:

<!-- illustrative -->
```nginx
location = /oauth2/auth {
    internal;
    proxy_pass http://<cluster-ingress-http>;
    proxy_set_header Host <auth-host>;
    proxy_set_header X-Scheme $scheme;
    proxy_set_header X-Auth-Request-Redirect $scheme://$host$request_uri;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Content-Length "";
    proxy_pass_request_body off;
    proxy_buffer_size 16k;
    proxy_buffers 4 16k;
}

location / {
    proxy_pass https://<cluster-ingress-https>;
    proxy_ssl_server_name on;
    proxy_ssl_name $host;
    proxy_ssl_verify on;
    proxy_ssl_trusted_certificate <front-ca-path>;
    auth_request /oauth2/auth;
    error_page 401 = https://<auth-host>/oauth2/start?rd=$scheme://$host$request_uri;

    auth_request_set $auth_token $upstream_http_x_auth_request_access_token;
    proxy_set_header X-Auth-Request-Access-Token $auth_token;
    auth_request_set $auth_cookie $upstream_http_set_cookie;
    add_header Set-Cookie $auth_cookie always;

    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_http_version 1.1;
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;
}
```

Both hops from the front to the cluster carry credentials. The sign-in subrequest is plain HTTP: the user's session cookie reaches `<cluster-ingress-http>` in clear, and the access token comes back in clear in its answer. Anyone who reads that path can act as the user: keep it on a network that only the front and the cluster share, or send the subrequest to `<cluster-ingress-https>` with the same `proxy_ssl_` lines and `proxy_ssl_name <auth-host>`. The main hop sends the token over HTTPS, where nginx checks no certificate by default. The four `proxy_ssl_` lines of `location /` send `<import-host>` as the TLS server name, so the ingress answers with the certificate of `<import-tls-secret>`. nginx then refuses a certificate that is not for `<import-host>` or that no authority in `<front-ca-path>` signed.

A front that only checks for a session needs none of the three additions below. The import needs the user's identity, and each addition prevents a failure:

| Addition | Lines | Without it |
| --- | --- | --- |
| The token header | `auth_request_set $auth_token ...` and `proxy_set_header X-Auth-Request-Access-Token $auth_token` | The service receives no token, and every call answers 401 with `token rejected: absent check failed`. Without `proxy_set_header`, the client's own header passes on, so the client chooses the token |
| The renewed cookie | `auth_request_set $auth_cookie ...` and `add_header Set-Cookie $auth_cookie always` | The browser keeps the old cookie, and oauth2-proxy renews the session on every request. Without `always`, nginx drops the cookie from a 4xx or 5xx answer |
| The 16k buffer | `proxy_buffer_size 16k` and `proxy_buffers 4 16k` in the subrequest's location | About a minute after sign-in, the first renewal answers 500 or 502, and the front's error log says `upstream sent too big header`: the sign-in answer carries a session cookie of about 3.3 KiB next to the token. Without `proxy_buffers`, nginx refuses the 16k size at its configuration check: `"proxy_busy_buffers_size" must be less than the size of all "proxy_buffers" minus one buffer` |

The header the proxy sets must be the exact `token.header` of the values, `X-Auth-Request-Access-Token` by default. The service reads that one header and no other, so another name answers every call with 401 `absent`. `$upstream_http_x_auth_request_access_token` keeps its name: it reads oauth2-proxy's answer, not the request.

The shared oauth2-proxy needs:

- `--set-xauthrequest=true` and `--pass-access-token=true`, which make `X-Auth-Request-Access-Token` exist in its answer.
- `--cookie-domain=.<base-domain>` and `--whitelist-domain=.<base-domain>`, so that the cookie set on `<auth-host>` reaches `<import-host>` and the return to `<import-host>` after sign-in is allowed. `<import-host>` must end in `.<base-domain>`.
- A server block for `<auth-host>` at the front, which serves the sign-in page and its callback. Without it, the browser sent to `https://<auth-host>/oauth2/start` lands on the front's default server.

Each flag changes the shared instance for every application behind it, as [the oauth2-proxy settings](#the-oauth2-proxy-settings) say. The tokens it passes are issued to its own Keycloak client, so set `keycloak.audience` to that client, or `keycloak.clientId` when `keycloak.audience` is empty, and check that it is in their `aud` claim: check 10 below shows a mismatch. Sharing also widens who can act as a user on the import. The browser sends the session cookie, which is enough to get a token through the front, to every host under `.<base-domain>`, a compromised one included. The import accepts every token issued to the shared client, so any application behind the front that receives a user's access token can replay it to the import in that user's name.

The three additions ran in the lab's gateway, `lab/gateway/gateway.conf`, with both buffer lines in the subrequest's location as above: [The session](deployment.md#the-session) says what each one fixed. The subrequest to the cluster's ingress with another `Host`, the sign-in host, the cookie domain, the redirect whitelist and the `proxy_ssl_` checks of the main hop are not proven in the lab. The checks below are their test.

| Check | Expected result | A failure means |
| --- | --- | --- |
| 1. The render with sign-in off, the first command under this table | `0` | An `auth-` annotation is left in `ingress.annotations`, such as `auth-always-set-cookie`. Delete it |
| 2. The render with sign-in on, the second command | `3` | The chart predates the switch |
| 3. The render with sign-in on and an empty address, the third command | It fails with `ingress.auth.url is required` | A render that passes: the chart predates the switch |
| 4. The pod and the Ingress, the fourth and fifth commands | `1/1 Running`, then `0` | Step 1 of [the checklist](#the-checklist) for the pod. A number above `0`: the release runs other values than step 1's |
| 5. Sign in, the sixth command | `302` and an address under `https://<auth-host>/oauth2/start`. In a browser, Keycloak's page, then the **Archives** screen with your name | A `403` at once: [the 403 note](troubleshooting.md#403-forbidden-at-sign-in). A `500` or a loop: the subrequest does not reach oauth2-proxy, so check `proxy_pass`, `Host <auth-host>` and the server block of `<auth-host>`. A `502` and `upstream SSL certificate verify error` in the front's error log: `<front-ca-path>` lacks the authority that signed the certificate of `<import-tls-secret>`, or the chain is deeper than nginx's default `proxy_ssl_verify_depth` of 1, so raise it |
| 6. A private window | The same `302`, never a `403` | The chain in front refuses before sign-in: [the 403 note](troubleshooting.md#403-forbidden-at-sign-in) |
| 7. A reload more than a minute after sign-in | The screen still answers, with no new sign-in | A `500` or `502` and `upstream sent too big header` in the front's error log: the 16k buffer is missing from the subrequest's location. A sign-in every minute: the cookie addition is missing |
| 8. A forged header, with [step 9's commands](#step-9-the-forged-header-check) sent to `https://<import-host>` | Both answer `200` with your name | Through the proxy, a `401` there is a failure: the proxy must replace the header from the sign-in answer, so a 401 shows that the forged value reached the service. A name other than yours: the proxy passes the client's header on |
| 9. Past the proxy, the seventh and eighth commands | `401` with the check `absent`: `token rejected: absent check failed` | `cannot create resource "pods/portforward"`: ask the administrators for that right. `connection refused`: the Service listens on another port than `8080`, so use `service.port` |
| 10. The service's log, the last command | No `refused a request` line with the check `issuer` or `audience` | `issuer`: `keycloak.realmUrl` differs from the token's `iss`. `audience`: `keycloak.audience`, or `keycloak.clientId` when `keycloak.audience` is empty, is not in the token's `aud` |

<!-- illustrative -->
```sh
helm template sealift-import sealift-import-0.12.0.tgz -f values.yaml | grep -c 'nginx.ingress.kubernetes.io/auth-'
helm template sealift-import sealift-import-0.12.0.tgz -f values.yaml --set ingress.auth.enabled=true --set ingress.auth.url=https://<auth-host>/oauth2/auth --set ingress.auth.signin=https://<auth-host>/oauth2/start | grep -c 'nginx.ingress.kubernetes.io/auth-'
helm template sealift-import sealift-import-0.12.0.tgz -f values.yaml --set ingress.auth.enabled=true --set ingress.auth.url= --set ingress.auth.signin=https://<auth-host>/oauth2/start
kubectl -n <namespace> get pods
kubectl -n <namespace> get ingress sealift-import -o yaml | grep -c 'nginx.ingress.kubernetes.io/auth-'
curl --cacert ca.pem -s -o /dev/null -w '%{http_code} %{redirect_url}\n' https://<import-host>/
kubectl -n <namespace> port-forward svc/sealift-import 18080:8080
curl -s -w '\n%{http_code}\n' http://127.0.0.1:18080/api/me
kubectl -n <namespace> logs deploy/sealift-import
```

The render commands run where the chart and the values are, the port-forward in a second terminal while `curl` runs. The NetworkPolicy admits only the ingress controller's namespace, and the importer holds no `curl`, so the check past the proxy goes through `kubectl port-forward` from your machine.

## Argo CD

Edit the two files of `deploy/argocd/` in the Git repository of your team, replacing every `<name>`:

- `repository.yaml` registers Harbor's chart path. Its `url` has no `oci://` prefix and the file holds no credential. Apply it, then add the pull robot's `username` and `password` to the Secret in the cluster with `kubectl -n argocd edit secret sealift-charts`, never to the file.
- `application.yaml` reads the chart from Harbor at the release in `targetRevision`, reads the values from `<values-repo-url>` as `$values`, creates the namespace, and syncs by hand.

The Application is named `sealift-import`, and Argo CD names the Helm release after it, so the commands of this page name the Deployment, the Service and the Ingress `sealift-import`. A release upgraded from the `sealift` chart keeps the name `sealift`, as [the upgrade](#from-the-sealift-chart) explains: in its commands, write `sealift` where this page writes `sealift-import`.

<!-- illustrative -->
```sh
kubectl apply -f deploy/argocd/repository.yaml
kubectl apply -f deploy/argocd/application.yaml
```

The chart marks the claim it creates so that `helm uninstall` and an Argo CD prune or delete keep it and its data.

## The sync

In Argo CD, open the Application `sealift-import`, review the diff, and sync. Read the diff of `publicKey`, `ca`, `keycloak.*`, `token.header`, `nexus.url` and `minio.url` line by line, as [the drop-in values](#the-drop-in-values) say. A render error names the value's key, since the chart fails before anything reaches the cluster. Then watch the pod:

<!-- illustrative -->
```sh
kubectl -n <namespace> get pods -w
kubectl -n <namespace> logs deploy/sealift-import
```

Argo CD renders the chart with `helm template` and shows no install notes. This page holds what the notes would print: the log command, the Secret, the key check and the network policy check.

## The checklist

Run the steps in order. A step is done when its expected result shows. The list ends on an archive imported `complete` and its packages installed from Nexus: a ready pod alone shows nothing about Nexus or MinIO.

| Step | Expected result | When it fails: look for | Fix |
| --- | --- | --- | --- |
| 1. The pod | `kubectl -n <namespace> get pods` shows `1/1 Running`, and the log says it listens | `ContainerCreating` with an event naming the Secret | Create the Secret of [the Secret](#the-secret) with its keys, `nexus-pip-password` included when `nexus.pipUser` is set |
| | | `CrashLoopBackOff` and exit code 2, with a log line that names a settings field, `token.header` included | Correct the value the line names. The service refuses to start on an empty header, an invalid name, or `Authorization`, `Cookie` or `Host` |
| | | `ImagePullBackOff` | Check `image.repository`, `imagePullSecrets` and the robot account |
| | | `Pending` | Check the claim's storage class and the `amd64` node selector |
| | | The sync fails with `admission webhook "validate.nginx.ingress.kubernetes.io" denied the request` and a message such as `annotation group ConfigurationSnippet contains risky annotation` | The controller refuses snippet annotations. Remove `configuration-snippet` from `ingress.annotations` and use `auth-always-set-cookie` as [the annotations](#annotations-on-the-imports-ingress) say. The pod can be `Running` while the Ingress does not exist, so check `kubectl -n <namespace> get ingress` |
| 2. TLS to the three services | The log shows no certificate error after the first request that reads MinIO, Nexus or Keycloak | `x509: certificate signed by unknown authority` | Give the authority in `ca.pem`, one bundle file for all three |
| 3. Sign in | Opening `https://<import-host>/` sends you to Keycloak, and back to the **Archives** screen with your name in the header | A redirect loop or a 500 at `/oauth2/` | Check the `/oauth2/` route and `--redirect-url`. With a proxy outside the cluster, run checks 5 and 6 of [its section](#sign-in-at-a-proxy-outside-the-cluster) |
| 4. The token | **Archives** lists your folder without an error | 401 naming `issuer`, `audience` or `signature` | Compare `keycloak.realmUrl` with the token's `iss`, `keycloak.audience` (`keycloak.clientId` when it is empty) with `aud`, and `keycloak.keySetUrl` with the realm's keys |
| | | 401 `absent` on every call after sign-in | The ingress forwards another header than `token.header`, or oauth2-proxy does not pass the access token. Check `auth-response-headers` and `--pass-access-token` |
| 5. A minute after sign-in | Reload the screen: it still answers | `upstream sent too big header`, or a 502 | Set `proxy-buffer-size` to `16k` and `auth-always-set-cookie` to `"true"`. With a proxy outside the cluster, run check 7 of [its section](#sign-in-at-a-proxy-outside-the-cluster) |
| 6. MinIO | **Archives** says `No archive in your folder` or lists archives | `MinIO is not configured` | The values hold no `minio.url`, or the settings file has no `minio` section |
| | | `MinIO has no bucket user-<name> yet: nothing to list` | Ask the administrators for the bucket `user-<name>` of the signed-in user |
| | | **Archives** shows `MinIO could not list packages/pip/: ` and MinIO's reason | The MinIO policy does not cover `packages/pip/`. Ask the administrators for the policy of [the request](admin-request.md#minio) |
| 7. The trusted key | The `Public key sha256` under Trusted key on the Instance page equals the fingerprint that step 3 of [the connected side](#the-connected-side) wrote down, as you received it by [another channel](#values-that-cross-by-another-channel) | A different value | The key in the values is from another volume. Download it again from the volume that exports |
| 8. The network policy | First run the command under this table with `-n <ingress-namespace>`: it must print `resolved` and an address, then `reached`, which proves the name, the address and the port. Then run it from a pod in another namespace: the pod starts, prints `resolved` and an address, then `blocked: timeout`. Only `blocked: timeout` on the connect line proves the policy, and a timeout without the first run proves nothing (a wrong port also times out) | `reached` on the connect line | The network plugin ignores the NetworkPolicy. Ask the administrators to enable enforcement before anyone relies on the policy |
| | | `not resolved: timeout`, and no connect line | The other namespace blocks DNS, so the check proved nothing. Take a namespace that allows egress and DNS |
| | | `not resolved: unknown name`, and no connect line | The address is wrong: the name `sealift-import.<namespace>.svc` did not resolve. The check proved nothing. Correct `<namespace>` and run it again |
| | | `blocked: Connection refused` | A host answered with a refusal, so no packet was dropped. Run `kubectl -n <namespace> get endpoints sealift-import`: with no address, the service has no ready pod and the check proved nothing. With an address, the policy does not drop the traffic: ask the administrators whether the plugin enforces NetworkPolicy and how it treats a denied connection |
| | | The pod never starts (`ErrImagePull`, `Pending`), or kubectl ends with `timed out waiting for the condition`, and no line is printed | The check proved nothing. Fix the pull (see below) and run it again |
| 9. A forged header | Run the commands under this table. The first answers 200 with your user name. The second, with forged headers added, answers 200 with the same name | Any 401, a name other than yours, or a 200 without the cookie | The ingress does not replace the header on every request. Check `auth-response-headers`. With a proxy outside the cluster, run checks 8 and 9 of [its section](#sign-in-at-a-proxy-outside-the-cluster) |
| 10. An import | In **Archives**, start the archive from [the connected side](#the-connected-side) with its sha256 in `Expected sha256 (optional)`, an npm archive and a Python one. Each import ends `Complete` | `Refused` with the signature check named | The trusted key differs from the exporting key. Redo step 7 |
| | | `Refused` with `the settings name no pip repository: set nexus.pip.repository` | The values hold no `nexus.pipRepository`. Set it and sync |
| | | `Incomplete` | Retry. Never remove anything: [the worst cases](#worst-cases-on-the-shared-repository) say why |
| 11. A real install | In an npm project whose lockfile names the archive's packages: `pnpm install --frozen-lockfile --registry <nexus-url>/repository/<nexus-repository>/` installs them | A `404` for a package | Nexus does not hold it. Look for an import that is not `Complete`, a version that an administrator removed since (see [the rollback list](#the-rollback-list)), a lockfile that names a package the archive did not carry, or a registry address other than `<nexus-url>/repository/<nexus-repository>/` |
| | In a Python 3.11 project: `pip install --only-binary :all: --index-url <nexus-url>/repository/<nexus-pypi-repository>/simple/ -r requirements.txt` installs every package of the archive | `No matching distribution found` | Nexus does not hold that version: look for an import that is not `Complete`, or a requirements file that names a package the archive did not carry |
| | | A certificate error | Add `--cert ca.pem`, or set `PIP_CERT`, with the authority of [the certificate](#the-certificate) |
| 12. Memory | After step 10, `kubectl -n <namespace> top pod` shows the peak. Write it down | An `OOMKilled` pod | Raise `resources.limits.memory`. The attempt ended `interrupted`, and a retry continues it |

### Step 8, the network policy check

Step 8 needs a network plugin that enforces NetworkPolicy. Without it, any pod of the cluster can reach the service, which still checks every token. The check runs the importer that Harbor already serves, with its `bash` and `getent`, so no other image crosses. `<other-namespace>` is any namespace that is neither `<namespace>` nor `<ingress-namespace>`, and it must allow egress and DNS: a policy there that drops the probe's own traffic also ends in a timeout, and proves nothing. The service is named `sealift-import` after the Application:

<!-- illustrative -->
```sh
kubectl -n <other-namespace> run reach-check --rm -i --restart=Never \
  --image=<harbor-host>/<harbor-project>/sealift-import:0.12.0 \
  --command -- bash -c 'addr=$(timeout 5 getent hosts sealift-import.<namespace>.svc); case $? in 0) addr=${addr%% *}; echo "resolved $addr" ;; 124) echo "not resolved: timeout"; exit ;; *) echo "not resolved: unknown name"; exit ;; esac; out=$(timeout 5 bash -c "exec 3<>/dev/tcp/$addr/8080" 2>&1); case $? in 0) echo reached ;; 124) echo "blocked: timeout" ;; *) read -r line <<<"$out"; echo "blocked: ${line##*: }" ;; esac'
```

The pod prints a resolve line, then a connect line when the name resolves. The resolve line has its own timeout, so a blocked DNS never reads as a dropped connection. The expected result is `resolved` and an address, then `blocked: timeout`: the packet was dropped, so the policy is enforced. `reached` means the policy is not enforced. `not resolved: timeout`, `not resolved: unknown name` and `blocked: Connection refused` are not a pass: the table says what each means. In the lab, at commit 56d33ff, the importer printed each of the five lines in the case the table gives it.

A pod that never starts proves nothing, and kubectl then ends with `timed out waiting for the condition`, which looks like a timeout. Open `kubectl -n <other-namespace> get pod reach-check` in a second terminal. If the pod is in `ErrImagePull` or `ImagePullBackOff`, the other namespace lacks the pull secret: create `<pull-secret>` there as [the Secret](#the-secret) shows, and add `--overrides='{"spec":{"imagePullSecrets":[{"name":"<pull-secret>"}]}}'`. A namespace that enforces the `restricted` standard refuses the pod at once, with a message that names the rule: take a namespace that does not.

That copy of the pull credential must not stay in a namespace that is not yours. Delete it when the check is done:

<!-- illustrative -->
```sh
kubectl -n <other-namespace> delete secret <pull-secret>
```

The command prints `secret "<pull-secret>" deleted`. An error `not found` means that no copy was left.

### Step 9, the forged header check

Sign in in a browser, open the developer tools and copy the session cookie of `<import-host>`: its name starts with `<cookie-name>`, and a session that does not fit one cookie is split into `<cookie-name>_0`, `<cookie-name>_1` and so on. Send every part. Run the baseline first, then the forged request:

<!-- illustrative -->
```sh
curl --cacert ca.pem -s -w '\n%{http_code}\n' -H 'Cookie: <cookie-name>=<session-cookie>' https://<import-host>/api/me
curl --cacert ca.pem -s -w '\n%{http_code}\n' -H 'Cookie: <cookie-name>=<session-cookie>' \
  -H 'X-Auth-Request-Access-Token: forged' -H 'X-Access-Token: forged' https://<import-host>/api/me
```

Each prints a JSON body with `"user"` and then `200`. Both must name you. If the baseline fails, the cookie is wrong and the check proved nothing: fix it first. In the forged request, any `401` is a failure: it shows that the service received the forged value, and answers 401 because the value is not a token. A stronger form forges with a valid token of a second test user, which the administrators can issue for the test: put it in both headers. The answer must still name you. An answer that names the second user means the ingress passes the client's header on.

## Checking that no import runs

**Imports** shows one user's imports. A sync, a backup and a restore concern every user's, so check the records of the whole cluster:

<!-- illustrative -->
```sh
kubectl -n <namespace> exec deploy/sealift-import -- grep -rlE '"status": "(queued|running)"' /data/imports
```

The check passes when the command prints no path and kubectl ends with `command terminated with exit code 1`, which is grep's answer for no match. Each printed path is an import with a queued or running attempt: wait, and run the command again. An `exit code 2`, a `No such file or directory` line or any kubectl error means the check did not run, and proves nothing.

## Upgrades

From 0.9.0, rename the image first. The import side runs `ghcr.io/morgankryze/sealift-import`, and the exporter refuses the import roles. Point `image.repository` in the values at `<harbor-host>/<harbor-project>/sealift-import`. A sync that bumps only the version leaves a pod that stops at its start, and its log reads:

```
sealift: this image runs the collection role; sealift import-server runs from ghcr.io/morgankryze/sealift-import
```

Nothing else changes on the import side: the records, the Secret and the other values carry over. [Deployment](deployment.md#from-090) gives the lab run that proved it.

1. Take [the backup](#backup-and-restore) of the import's records, and of the collection's volume when the connected side changes.
2. Carry the new importer and chart through [Harbor](#from-ghcr-through-the-key-into-harbor).
3. Bump `targetRevision` in `application.yaml` to the new release, and `image.tag` if you pin it. From 0.12.0, follow [the move to the new chart name](#from-the-sealift-chart) instead.
4. Run [the check](#checking-that-no-import-runs) until it passes.
5. For the first release that imports Python packages: have the MinIO policy extended to `packages/pip/`, as [the request](admin-request.md#minio) gives it, or **Archives** shows `MinIO could not list packages/pip/: ` with MinIO's reason on every refresh. Set `nexus.pipRepository`, and `nexus.pipUser` with its Secret key when the role is on a second user, or a Python archive is refused with `the settings name no pip repository: set nexus.pip.repository`.
6. Sync. An import that is running at the sync ends `interrupted`, and a retry continues it.

The connected side changes `SEALIFT_IMAGE` in `.env`, then `docker compose pull && docker compose up -d`. Sessions, archives, settings and the key carry over. From 0.7.0, copy the release's `compose.yaml` first, for its longer healthcheck start, as [Deployment](deployment.md#from-070) describes with the rollback.

### From the sealift chart

Up to 0.12.0, the chart was named `sealift`. From the next release it is named `sealift-import`, as the image it runs, and every name it renders derives from the chart's name. A release that changes only its chart renders a new Deployment, Service and Ingress beside the old ones, so two Ingresses claim one host. It also renders a new empty claim beside the one that holds the import records. Helm and Argo CD keep that old claim, so no record is lost, but the service no longer reads it. The line `nameOverride: sealift` makes the new chart render the names, the selectors and the claim that the `sealift` chart rendered.

Keep the Application's name `sealift`. Argo CD names the release after the Application, and the release's name and `nameOverride` together give every object its name. Never replace the old Application with the example of `deploy/argocd/`, which is named `sealift-import`: `helm template sealift-import sealift-import-0.12.0.tgz --set nameOverride=sealift` renders the claim `sealift-import`, a new empty claim.

1. Take [the backup](#backup-and-restore) and run [the check](#checking-that-no-import-runs), as steps 1 and 4 above say, on `deploy/sealift` in place of `deploy/sealift-import`: the release keeps the name `sealift` before and after the upgrade.
2. Carry the new chart through [Harbor](#from-ghcr-through-the-key-into-harbor). It lands beside the old one, under the name `sealift-import`.
3. Add this line to `<values-path>/values.yaml`, and commit it before you change the Application:

   <!-- illustrative -->
   ```yaml
   nameOverride: sealift
   ```

4. In the Application `sealift`, change the source's `chart: sealift` to `chart: sealift-import`, and `targetRevision` to the new release. Keep its name and every other field.
5. In Argo CD, read the diff before you sync. It must change existing objects only, such as their `helm.sh/chart` label and the image tag. When it shows an object to create or to delete, stop: the render did not read the override. Check that the values file Argo CD reads holds the line, refresh, and read the diff again.
6. Sync. **Imports** lists the same imports as before the upgrade.

When a sync ran without the line, the release holds objects whose names start with `sealift-sealift-import`, a claim among them. Check that the new claim holds no import:

<!-- illustrative -->
```sh
kubectl -n <namespace> exec deploy/sealift-sealift-import -- ls -A /data/imports
```

An empty answer means it holds none. A listed folder is an import that ran after the sync and lives only on that claim: back it up with the commands of [the backup](#backup-and-restore), run on `deploy/sealift-sealift-import`, and keep the claim. Then add the line as in step 3, resync, and let Argo CD delete the objects whose names start with `sealift-sealift-import`. The chart keeps every claim it creates, so the new claim stays. Delete it by hand only when the check printed nothing:

<!-- illustrative -->
```sh
kubectl -n <namespace> delete pvc sealift-sealift-import
```

## Backup and restore

Take both when [no import runs](#checking-that-no-import-runs). Take one as well before an upgrade, and before you delete a claim.

The import's records, under `/data/imports`. Count the records, write the backup, and read it back:

<!-- illustrative -->
```sh
kubectl -n <namespace> exec deploy/sealift-import -- sh -c 'find /data/imports -name import.json | wc -l'
kubectl -n <namespace> exec deploy/sealift-import -- tar czf - -C /data imports > imports-backup.tgz && echo "backup written"
tar tzf imports-backup.tgz > /dev/null && echo "backup readable"
```

The first command prints the number of records. Both `echo` lines must appear. A missing line, or any error, means the backup is not usable: do not rely on the file.

To restore, use a pod whose `/data/imports` is empty. Restoring over records overwrites them, so check first:

<!-- illustrative -->
```sh
kubectl -n <namespace> exec deploy/sealift-import -- ls -A /data/imports
```

The command must print nothing. A `No such file or directory` line means the claim is new and empty: that is fine as well. When it lists anything, stop: the pod holds records, and the restore would replace them. Then extract the backup, restart the pod, and count the records again:

<!-- illustrative -->
```sh
kubectl -n <namespace> exec -i deploy/sealift-import -- tar xzf - -C /data < imports-backup.tgz
kubectl -n <namespace> rollout restart deploy/sealift-import
kubectl -n <namespace> rollout status deploy/sealift-import
kubectl -n <namespace> exec deploy/sealift-import -- sh -c 'find /data/imports -name import.json | wc -l'
```

The restart makes the service read the restored records, and the count must equal the one taken before the backup. The pod runs as user 10000, which owns what it extracts, so no `chown` is needed. The claim itself survives `helm uninstall` and an Argo CD prune.

The collection's volume holds the private key. Check that the volume exists, stop the container, archive the volume, start again, and read the archive back:

<!-- illustrative -->
```sh
docker volume inspect sealift-data > /dev/null && echo "volume found"
docker compose stop sealift
docker run --rm -v sealift-data:/data:ro -v "$PWD":/backup alpine \
  tar czf /backup/sealift-data.tar.gz --exclude=./cache --exclude=./trivy-cache -C /data .
docker compose start sealift
tar tzf sealift-data.tar.gz | grep private/signing-key.pem
```

`volume found` must print first: a missing volume ends with `No such volume`, and a `docker run` on a wrong name creates an empty one and archives nothing. The last command must print the key's path, `./private/signing-key.pem`. Keep that archive as you keep the key.

## Logs

| Side | Command |
| --- | --- |
| Import service | `kubectl -n <namespace> logs deploy/sealift-import` |
| Collection | `docker compose logs -f sealift` |

## Worst cases on the shared repository

The import publishes into the npm hosted repository that Package Pusher writes to. That repository is production: a package an import publishes is installable at once by every project that reads it. Each worst case has its guard.

| Worst case | Guard |
| --- | --- |
| A wrong archive reaches Nexus | The import writes nothing until the signature verifies with the trusted key, the sha256 you give matches, the archive's sha256 and size match the manifest, and each tarball matches its manifest entry. Fill `Expected sha256 (optional)` on every import into this repository, with the sha256 you received by [another channel](#values-that-cross-by-another-channel) |
| A version Nexus holds is replaced | The import reads each version before its upload and fails one held with other bytes (kind `conflict`), and reads it back after and fails one Nexus serves with other bytes (kind `nexus`). The repository allows redeploy and the request asks no change, since Package Pusher republishes there |
| A race with Package Pusher | Never start a Package Pusher publish into the repository while an import is queued or running, for any user: [the check](#checking-that-no-import-runs) covers the whole cluster. A version uploaded by both tools between the import's check and its upload leaves the last writer's bytes. **Imports** and an import's panel show `Queued` and `Running`: [Importing](importing.md#imports) |
| A partial publish | An attempt that ends `Incomplete` keeps what it published, the archive and its manifest in MinIO, and its records. A project whose lockfile names a missing package cannot install until a retry ends `Complete`. The next step is the retry, which uploads only what Nexus lacks, never a removal |
| A newer `latest` | See below |
| A rollback | See [the rollback list](#the-rollback-list) |

### The `latest` tag

The import writes no dist-tag. It uploads tarballs through Nexus's component upload and nothing else. A lab run on 2026-11-19 on Nexus 3.96.5 showed what Nexus does with `latest` on such an upload: uploading 2.0.0, then 1.0.0, then 1.5.0 kept `latest` at 2.0.0; a prerelease 3.0.0-beta.1 kept it at 2.0.0; a newer stable 2.1.0 moved it to 2.1.0. So an upload never moves `latest` backward or to a prerelease, and moves it forward when it carries a newer stable version than the repository holds. A bare `npm install <name>` then gets that version. An install from a lockfile or a range does not change. The run did not cover `npm publish`, which Package Pusher uses.

Where the target Nexus is another version, this is not proven there. Before the first import, run the check on a hosted npm repository other than the shared one. Three choices keep it from touching production:

- The repository `<test-repository>` is in no group. A group that serves it would hand the probe to every project that reads the group.
- The package is named `@sealift-probe/latest-check`, a scoped name that no registry in front of Nexus can hold, so nothing real can answer for it.
- The account `<probe-user>` is an administrator's or a probe account of its own, never the import's user, whose credential must not leave the service.

Upload the probe at `2.0.0`, `1.0.0`, `1.5.0`, `3.0.0-beta.1` and `2.1.0` in that order, and read the tag after each upload. `ca.pem` is the authority bundle of the values. `curl` asks for the password each time:

<!-- illustrative -->
```sh
mkdir probe && cd probe
for v in 2.0.0 1.0.0 1.5.0 3.0.0-beta.1 2.1.0; do
  printf '{"name":"@sealift-probe/latest-check","version":"%s"}\n' "$v" > package.json
  npm pack --silent
  curl --cacert ../ca.pem -s -o /dev/null -w 'upload %{http_code}\n' -u <probe-user> \
    -F "npm.asset=@sealift-probe-latest-check-$v.tgz" \
    "<nexus-url>/service/rest/v1/components?repository=<test-repository>"
  curl --cacert ../ca.pem -s -u <probe-user> "<nexus-url>/repository/<test-repository>/@sealift-probe%2flatest-check" \
    | grep -o '"dist-tags":{[^}]*}'
done
```

Each round prints `upload 204`, then the tags. Any other code is a failed upload: stop. A missing line means the read failed, and the round proved nothing. The tags must read `"dist-tags":{"latest":"2.0.0"}` after the first four uploads (2.0.0, 1.0.0, 1.5.0 and 3.0.0-beta.1) and `"dist-tags":{"latest":"2.1.0"}` after the last. Then delete the component `@sealift-probe/latest-check` in Nexus under **Browse**, and the folder `probe`.

### The rollback list

sealift holds no delete right in Nexus, and this kit adds no route to delete. A rollback is an administrator's act, from a list that the import's records give. The list holds, for one import, every package that any of its attempts published, as `name@version`. It never holds a package that was only `present`, which Nexus held before the import and which may be Package Pusher's. It lists apart the packages that may have landed: a package that failed with the kind `interrupted`, `nexus` or `local`, a package left pending, and a failure with no kind. `local` is a failure on the import's own side, such as the read-back after an upload, so the upload may have happened. A third list holds the packages that never reached an upload.

The records sit under `/data/imports/<user>/<id>/import.json`. `sealift rollback-list`, in the importer the pod runs, reads one record and writes nothing:

<!-- illustrative -->
```sh
kubectl -n <namespace> exec deploy/sealift-import -- ls /data/imports/<user>
kubectl -n <namespace> exec deploy/sealift-import -- sealift rollback-list /data/imports/<user>/<id>/import.json
```

The output has three parts:

| Part | What it holds |
| --- | --- |
| `Published by this import:` | One `name@version` per package that an attempt uploaded |
| `Possibly published, check each in Nexus first:` | Each package that may have landed, followed by one line for every attempt that touched it, in the form `attempt <n>: state=<state> kind=<kind> reason=<reason> started=<time> ended=<time>`, with `-` for a value the record does not hold |
| `Never uploaded, nothing to remove:` | Each package whose every attempt failed before any upload: the reason starts with `repository check failed:`, or the kind is `conflict`, `mismatch` or `source` |

The command prints all three headings every time; a heading with nothing under it is empty. An import that ended `Complete` can still list a package under `Possibly published` when one of its attempts failed it before a later attempt found it present. Nothing is listed when the path is wrong: a path that is no record prints `<path> is not an import record` on stderr and exits 1, and a missing or extra argument prints `usage: sealift rollback-list <import.json>` and exits 2. In the lab, at commit 56d33ff, it printed the same output as 0.9.0's script on each of 26 records.

Steps for the administrator:

1. For each package under `Published by this import:`, decide whether it must go, and read its asset in Nexus as step 2 says before you delete it: another tool can have replaced the version since. Deleting a version breaks any project that installed it.
2. For each package under `Possibly published`, check in Nexus before you delete anything. Such a package may be one that Package Pusher published. Open the component in Nexus under **Browse** and read its asset. Both must hold: the uploader is the sealift publisher user, and the upload time falls between the start and the end of one of the attempt lines listed for that package. When either fails, leave the component.
3. Leave every package of the third part. Its attempts never reached an upload, so a version Nexus holds under that name was never this import's. Delete nothing there.
4. Before you delete a version, list the other imports whose records name the package:

   <!-- illustrative -->
   ```sh
   kubectl -n <namespace> exec deploy/sealift-import -- grep -rl '"name": "<name>"' /data/imports
   ```

   Each path is an import that carries that package, possibly at that version, this import included. Any of them that did not end `Complete` publishes the version again on its next retry, or on a new start of its archive, because an upload sends every version Nexus lacks. So, for a version you remove because it is bad: before you delete it, have each such archive removed from its user's MinIO folder, or tell its users not to retry or start it again. An import that ended `Complete` has no archive left to publish from; its users need a fresh export, imported again, if they still need a good version.
5. In Nexus, open **Browse**, select the repository, find the component, select **Delete component**, and confirm. The same is available through the REST API as `DELETE /service/rest/v1/components/<component-id>` for a user with the delete privilege.
6. Record what you deleted.

What a deletion does to `latest` and to the package's metadata is not proven in the lab. A package found bad after the import goes through the same list.
