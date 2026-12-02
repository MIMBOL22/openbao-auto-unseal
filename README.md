# openbao-plugin-kms-yc

An [OpenBao](https://openbao.org) external KMS plugin that implements native
**auto-unseal** on top of **Yandex Cloud KMS** (symmetric keys).

OpenBao 2.6+ can load KMS providers as out-of-process plugins:

```hcl
plugin "kms" "yc" {
  command = "openbao-plugin-kms-yc"
}

seal "yc" {
  key_id           = "abj0123456789abcdefg"
  credentials_file = "/openbao/userconfig/yc-kms/sa-key.json"
}
```

The plugin speaks the `go-kms-wrapping` plugin protocol (gRPC over the
`OPENBAO_KMS_PLUGIN` handshake) and serves a `wrapping.Wrapper`
implementation for Yandex Cloud KMS.

## How it works

Yandex Cloud KMS only offers symmetric `encrypt`/`decrypt`, so the plugin uses
standard envelope encryption:

1. A random 256-bit data encryption key (DEK) is generated in the plugin
   process.
2. The secret (the OpenBao root key) is encrypted locally with AES-256-GCM
   using that DEK.
3. The DEK is sent to Yandex Cloud KMS `SymmetricCrypto.Encrypt` and the
   returned ciphertext is stored in `BlobInfo.KeyInfo.WrappedKey`.
4. On decrypt the wrapped DEK is sent to Yandex Cloud KMS
   `SymmetricCrypto.Decrypt`, then the AES-256-GCM payload is opened locally.

Only the 32-byte DEK ever leaves the pod, and it is only readable through the
KMS key. The DEK is regenerated on every `Encrypt` call.

## Requirements

- OpenBao 2.6.0 or newer (2.7 removed most vendor seals from the core binary,
  making the plugin the supported way to use third-party KMS providers).
- A Yandex Cloud **symmetric** KMS key.
- A service account with the `kms.keys.encrypterDecrypter` role on that key
  (encrypt/decrypt only, no key management), authenticated with either an
  authorized key file or instance metadata.
- Network egress to `https://kms.yandex` and
  `https://iam.api.cloud.yandex.net` (or the metadata endpoint when running
  inside a Yandex Cloud VM).

## Build

```bash
go build -trimpath -o bin/openbao-plugin-kms-yc ./cmd/openbao-plugin-kms-yc
go test ./...
```

Container image:

```bash
docker build \
  --build-arg VERSION=v0.1.0 \
  -t registry.example.com/mptech/openbao-plugin-kms-yc:v0.1.0 .
```

The image is Alpine-based and includes CA certificates. It is designed both to
be executed directly as an OCI plugin and to be used as an init container that
installs the binary into OpenBao's `plugin_directory`.

## OpenBao configuration

`plugin_directory` must be set and the binary must exist inside it. KMS plugins
cannot be registered through the API because they are needed while the server
is still sealed, so declarative configuration is the only option. A `version`
is not required for `kms` plugins that use `command`.

```hcl
plugin_directory = "/openbao/plugins"

plugin "kms" "yc" {
  command = "openbao-plugin-kms-yc"
}

seal "yc" {
  key_id           = "abj0123456789abcdefg"
  credentials_file = "/openbao/userconfig/yc-kms/sa-key.json"
}
```

The name in `seal` must match the name in `plugin`. If a KMS provider is both
built into OpenBao and installed as a plugin, the plugin takes priority.

Optional hardening: pin the binary checksum (64 hex characters) with
`sha256sum = "..."` inside the `plugin` block.

> **Plugin environment caveat.** When a `plugin` block has no `env` attribute,
> the child process inherits the OpenBao process environment. As soon as you
> list any `env` entry, OpenBao starts the plugin with **exactly** those
> variables — no `PATH`, no `HOME`, no `HTTPS_PROXY`, no inherited `YC_*`.
> Prefer configuring the plugin through the pod environment, or list every
> variable the plugin needs (including the CA/proxy variables) explicitly.

## Configuration reference

Settings can be provided in the `seal "yc"` stanza and through environment
variables. Following OpenBao's convention, **environment variables take
precedence** over the stanza. Environment access can be disabled by a caller
that passes `WithDisallowEnvVars` (OpenBao itself does not).

| `seal "yc"` key | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `key_id` | `YC_KMS_KEY_ID` | — (required) | Symmetric KMS key ID. |
| `endpoint` | `YC_KMS_ENDPOINT` | `https://kms.yandex` | KMS crypto API base URL. |
| `credentials_file` | `YC_SA_KEY_FILE` | — | Service account authorized key JSON (`yc iam key create`). Also accepted: `sa_key_file`, `service_account_key_file`. |
| `iam_token` | `YC_IAM_TOKEN` | — | Static IAM token. **Testing only**; expires within 12 hours. |
| `iam_endpoint` | `YC_IAM_ENDPOINT` | `https://iam.api.cloud.yandex.net/iam/v1/tokens` | JWT-to-IAM-token exchange endpoint. |
| `metadata_url` | `YC_METADATA_URL` | `http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token` | Instance metadata token endpoint. |
| `aad` | — | — | Additional authenticated data sent to KMS. **Immutable for an existing cluster.** |
| `timeout` | `YC_KMS_TIMEOUT` | `10s` | Timeout for a single HTTP attempt. |
| `max_retries` | — | `3` | Additional attempts on 429/5xx/network errors. |
| `verify_on_start` | `YC_KMS_VERIFY_ON_START` | `true` | Perform an encrypt/decrypt canary during `SetConfig`. |

Authentication is selected in this order:

1. `credentials_file` / `YC_SA_KEY_FILE` — PS256-signed JWT exchanged for an
   IAM token, cached until shortly before it expires.
2. `YC_IAM_TOKEN` — a pre-issued IAM token.
3. Instance metadata — token for the VM's default service account.

The plugin's own log level is controlled with `YC_KMS_LOG_LEVEL`
(`debug`, `info`, `warn`, `error`). Logs are JSON on stderr.

## Health checks

Two independent mechanisms exist:

- **OpenBao seal health check** (recommended, built in). OpenBao periodically
  encrypts and decrypts a small random payload through the seal and logs a
  warning when it fails. Tune it in the `seal` stanza with
  `health_check_enabled`, `health_check_timeout`, `health_check_interval` and
  `health_check_interval_unhealthy`.
- **Plugin `-health-check`** (optional). Runs one KMS encrypt/decrypt roundtrip
  and exits non-zero on failure. Useful as a Kubernetes exec probe or for
  manual diagnostics:

  ```bash
  openbao-plugin-kms-yc -health-check -timeout=10s \
    -key-id abj0123456789abcdefg \
    -credentials-file /openbao/userconfig/yc-kms/sa-key.json
  ```

  Without flags it reads `YC_KMS_KEY_ID`, `YC_SA_KEY_FILE`, `YC_KMS_ENDPOINT`,
  etc. from the environment, so an exec probe works when the plugin is
  configured through environment variables.

`verify_on_start` additionally implements a fail-fast canary: if the KMS key is
unreachable or the service account lacks the role, OpenBao refuses to start
with a clear error instead of failing later during unseal.

## Deployment

### Init container (recommended)

Use the plugin image as an init container and install the binary into a shared
`emptyDir` mounted at OpenBao's `plugin_directory`:

```yaml
server:
  volumes:
    - name: plugins
      emptyDir: {}
    - name: yc-kms-sa
      secret:
        secretName: openbao-yc-kms-sa
        defaultMode: 0400

  volumeMounts:
    - name: plugins
      mountPath: /openbao/plugins
    - name: yc-kms-sa
      mountPath: /openbao/userconfig/yc-kms
      readOnly: true

  extraInitContainers:
    - name: install-yc-kms-plugin
      image: registry.example.com/mptech/openbao-plugin-kms-yc:v0.1.0
      command: ["/openbao-plugin-kms-yc", "-install", "/openbao/plugins"]
      volumeMounts:
        - name: plugins
          mountPath: /openbao/plugins
```

`-install DIR` copies the running executable to
`DIR/openbao-plugin-kms-yc` with mode `0755` (no shell required).

See [`deploy/helm-values.yaml`](deploy/helm-values.yaml) for a complete Helm
values file and [`deploy/openbao-yc-kms.hcl`](deploy/openbao-yc-kms.hcl) for the
raw server configuration.

### OCI plugin image

OpenBao can download and verify plugins from an OCI registry:

```hcl
plugin "kms" "yc" {
  image = "registry.example.com/mptech/openbao-plugin-kms-yc:v0.1.0"
  # or pin by digest:
  # image = "registry.example.com/mptech/openbao-plugin-kms-yc@sha256:..."
}
```

The image must contain the binary in its root directory and set `ENTRYPOINT` or
`CMD`; this repository's Dockerfile does both.

### Custom OpenBao image

Alternatively, copy `bin/openbao-plugin-kms-yc` into
`/openbao/plugins/` in a derived OpenBao image.

## IAM setup

```bash
yc iam service-account create --name openbao-kms-sa
yc kms symmetric-key add-access-binding \
  --id abj0123456789abcdefg \
  --role kms.keys.encrypterDecrypter \
  --service-account-name openbao-kms-sa
yc iam key create --service-account-name openbao-kms-sa --output sa-key.json
```

`kms.keys.encrypterDecrypter` is sufficient: the plugin never reads key
metadata, never rotates keys and never manages versions. Do **not** grant
`kms.admin` or `kms.editor`.

Store `sa-key.json` in a Kubernetes Secret (or Lockbox) and mount it read-only.
When OpenBao runs on a Yandex Cloud VM with a service account attached, omit
`credentials_file` and let the plugin use the metadata service; that avoids a
long-lived static key entirely.

> **Metadata mode in Kubernetes.** The metadata service returns the token of
> the **node's** service account, not a pod-specific identity, and pods must be
> able to reach `169.254.169.254`. On the k3s nodes described in the platform
> design the attached account is the node service account (registry puller), so
> metadata mode would fail with `403` unless that account is also granted
> `kms.keys.encrypterDecrypter` — which is not recommended. Use
> `credentials_file` (or a future workload-identity integration) for pods.

A Terraform example for the key, service account, role binding and access key
lives in [`deploy/terraform-example.tf`](deploy/terraform-example.tf).

## Key rotation and lifecycle

- **Version rotation is transparent.** `Encrypt` always uses the key's primary
  version; `Decrypt` lets Yandex Cloud KMS select the version from the
  ciphertext. Rotating a key (manually or on a schedule) requires no OpenBao
  action and no re-unseal, and older stored blobs stay readable.
- `KeyId` therefore reports the stable KMS key ID, not a version. OpenBao will
  not automatically rewrap the stored root key when a new version appears —
  this is not required because decryption follows the ciphertext's version.
- **Never change `aad`** on a running cluster: it is part of the KMS
  authenticated-encryption context and old blobs would no longer decrypt.
- **Never delete the key or destroy all of its versions.** The root key is
  stored only as KMS ciphertext; losing the key means losing the ability to
  unseal the cluster. Keep the OpenBao recovery keys offline as a last resort
  and protect the key with the same care as the cluster's data.
- Switching an existing Shamir-sealed cluster to this seal requires a seal
  migration (`bao operator unseal -migrate` flow). Plan it as a maintenance
  operation; the plugin itself does not perform migrations.

## Failure behaviour

| Situation | Behaviour |
| --- | --- |
| KMS unreachable or misconfigured at startup | Startup canary fails; the plugin returns an error, OpenBao exits and the pod restarts with backoff. The node could not unseal anyway. |
| KMS becomes unreachable while running | Requests fail after `max_retries`; OpenBao's seal health check logs warnings and retries every `health_check_interval_unhealthy`. An already unsealed node keeps serving traffic; unseal after a restart fails until KMS recovers. |
| IAM token expired | The plugin refreshes the token proactively and retries once on HTTP 401. |
| HTTP 429 / 5xx / network error | Retried with exponential backoff (200 ms up to 2 s), up to `max_retries` additional attempts. |
| HTTP 400 / 401 / 403 / 404 | Not retried; the Yandex Cloud error code, message and request ID are returned and logged. |
| Context cancelled (pod shutdown, probe timeout) | Returned immediately without retries. |

## Security notes

- The plugin never logs plaintext, ciphertext, DEKs, IAM tokens or service
  account key material. Log lines contain the key ID, endpoint, auth mode, key
  version, HTTP status, request ID and latency only.
- Error strings from Yandex Cloud are truncated and stripped of newlines;
  request bodies are never included.
- The DEK exists in memory only for the duration of one operation and is
  generated with `crypto/rand`.
- Least privilege: `kms.keys.encrypterDecrypter` on a single key. Use a
  dedicated key and service account per OpenBao cluster/environment.
- Prefer instance metadata over a static authorized key. If a key file is used,
  mount it from a Secret with mode `0400` and rotate it periodically.
- The plugin binary runs as a child of OpenBao with the same privileges. Keep
  `plugin_directory` root-owned and not writable by the OpenBao user, and pin
  `sha256sum` in the `plugin` block when using `command`.
- TLS verification uses the system trust store; set `SSL_CERT_FILE` for a
  private CA and `HTTPS_PROXY` for an egress proxy (remember the plugin `env`
  caveat above).
- `YC_IAM_TOKEN` / `iam_token` is for tests and short-lived operations only.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `unknown wrapper: yc` or `unknown plugin: yc` | `plugin "kms" "yc"` missing, `plugin_directory` not set, or the binary is not executable/present in `plugin_directory`. |
| `plugin directory not configured` | `plugin_directory` is empty. |
| `key_id is required` | Neither `key_id` nor `YC_KMS_KEY_ID` is set. |
| `yc kms: encrypt: http 403 ... permission denied` | Service account lacks `kms.keys.encrypterDecrypter` on the key, or the key ID is wrong. |
| `yc kms: encrypt: http 401 ... unauthenticated` | Authorized key revoked/rotated, or metadata service not reachable from the pod. |
| `service account key ... is missing id, service_account_id or private_key` | The mounted file is not a `yc iam key create` JSON. |
| `x509: certificate signed by unknown authority` | CA bundle missing in the image or through `SSL_CERT_FILE`. |
| Plugin starts but OpenBao says `seal` name is unknown | The names in `plugin` and `seal` differ. |

## Limitations

- Only the **auto-unseal** (`wrapper`) protocol is served. The newer
  `kms.KMS` interface used by OpenBao's External Keys feature is not
  implemented yet.
- One KMS key per plugin instance; multi-region or per-namespace seal
  configurations are out of scope.
- No caching of KMS results: every seal operation calls Yandex Cloud KMS.
  OpenBao only needs this at startup/unseal and for the periodic health check.

## Layout

```
cmd/openbao-plugin-kms-yc/   plugin entrypoint, -install and -health-check
internal/yckms/              Yandex Cloud KMS REST client and IAM tokens
internal/wrapper/            wrapping.Wrapper implementation (envelope crypto)
deploy/                      HCL, Helm values and Terraform examples
```
