# scaleway-kms-integration

Use [Scaleway Key Manager](https://www.scaleway.com/en/key-manager/) (KMS) to
auto-unseal [HashiCorp Vault](https://www.vaultproject.io/).

Vault ships native auto-unseal seals for AWS KMS, GCP KMS, Azure Key Vault and
a few others — but **not** for Scaleway. This project fills that gap with two
pieces:

1. **`pkg/scalewaykms`** — a [`go-kms-wrapping`](https://github.com/hashicorp/go-kms-wrapping)
   v2 `Wrapper` implemented on top of Scaleway Key Manager. It does envelope
   encryption: a local AES-GCM data key encrypts the payload, and the data key
   is wrapped by a Scaleway KMS key (the KEK). Usable by anything that consumes
   a `go-kms-wrapping` wrapper.
2. **`cmd/unsealer`** — a small controller that keeps a Shamir-sealed Vault
   unsealed without a native KMS seal. On first run it initializes Vault,
   wraps the unseal key shares and root token with Scaleway KMS, and persists
   the ciphertext. Whenever Vault is found sealed, it unwraps the shares via
   KMS and submits them. Runs against **stock, unmodified Vault**.

Because the KEK never leaves Scaleway — only encrypt/decrypt calls cross the
wire — revoking the Scaleway API credential or disabling the key makes the
persisted unseal material undecryptable everywhere it is stored.

## Why an external controller instead of a native seal?

Vault OSS compiles its seal wrappers in; there is no plugin interface to add a
new KMS seal without forking and rebuilding Vault. Running an external
controller against a Shamir-sealed Vault gets you auto-unseal with the upstream
Vault image and no fork to maintain. The `go-kms-wrapping` wrapper in this repo
is still provided separately, so it *can* be linked into a custom Vault build
if you ever want a true native seal.

## How it works

```
        ┌─────────────────┐   init / unseal   ┌───────────────┐
        │   unsealer      │ ────────────────▶ │     Vault     │
        │  (this project) │ ◀──────────────── │ (Shamir seal) │
        └────────┬────────┘   seal status     └───────────────┘
                 │
   wrap / unwrap │ unseal shares (envelope: AES-GCM DEK, KEK-wrapped)
                 ▼
        ┌─────────────────┐        ┌──────────────────────────┐
        │ Scaleway Key    │        │ state store              │
        │ Manager (KEK)   │        │ (Kubernetes Secret/file) │
        └─────────────────┘        └──────────────────────────┘
```

The state store holds only KMS-ciphertext; it is useless without access to the
Scaleway KMS key.

## Prerequisites

- A Scaleway Key Manager **key** to act as the KEK (symmetric).
- A Scaleway **API key** (access key + secret key) whose IAM policy permits
  Key Manager encrypt/decrypt on that key.
- A reachable Vault server.

## Configuration

The `unsealer` command is configured entirely through environment variables:

| Variable | Default | Description |
|---|---|---|
| `VAULT_ADDR` | — | Vault address (single node). Standard `VAULT_*` TLS vars are honoured. |
| `VAULT_UNSEAL_ADDRS` | — | Comma-separated address of every node in an HA Raft cluster. The first is the bootstrap node (the only one initialized); the rest join via `retry_join` and are unsealed once joined. Overrides `VAULT_ADDR` when set. |
| `SCW_ACCESS_KEY` | — | Scaleway API access key. |
| `SCW_SECRET_KEY` | — | Scaleway API secret key. |
| `SCW_KMS_KEY_ID` | — | **Required.** Scaleway Key Manager key id (the KEK). |
| `SCW_DEFAULT_REGION` | `fr-par` | Region of the KMS key. |
| `SCW_DEFAULT_PROJECT_ID` | — | Project of the KMS key (optional). |
| `UNSEAL_SHARES` | `1` | Shamir key shares generated at init. |
| `UNSEAL_THRESHOLD` | `1` | Shamir unseal threshold. |
| `POLL_INTERVAL` | `10s` | Reconcile interval. |
| `STORE_BACKEND` | `kube` | `kube` (Kubernetes Secret) or `file`. |
| `STORE_NAMESPACE` | — | Namespace for the state Secret (`kube`). |
| `STORE_SECRET_NAME` | `vault-unseal-keys` | State Secret name (`kube`). |
| `STORE_FILE_PATH` | — | State file path (`file`). |

> Splitting into multiple shares (`UNSEAL_SHARES`/`UNSEAL_THRESHOLD` > 1) still
> auto-unseals — every share is wrapped by the same KMS key. It adds
> defence-in-depth only if you also distribute the *stored* shares across
> separate stores, which this controller does not do out of the box.

## Deployment

A reference Kubernetes manifest (ServiceAccount, least-privilege RBAC,
Deployment) is in [`deploy/kubernetes/unsealer.yaml`](deploy/kubernetes/unsealer.yaml).
The controller needs RBAC to `create` Secrets in its namespace and
`get`/`update` its own state Secret.

## Using the wrapper as a library

```go
import (
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/rjboezeman/scaleway_kms_integration/pkg/scalewaykms"
)

w := scalewaykms.NewWrapper()
if _, err := w.SetConfig(ctx, wrapping.WithKeyId(keyID)); err != nil {
	return err
}
// Credentials and region are read from SCW_ACCESS_KEY / SCW_SECRET_KEY /
// SCW_DEFAULT_REGION, or pass them via wrapping.WithConfigMap.

blob, err := w.Encrypt(ctx, []byte("secret"))
// ...
plaintext, err := w.Decrypt(ctx, blob)
```

## Build and test

```sh
make check      # go vet + go test + gofmt check
make build
make docker     # build the container image
```

## Security model

- The KEK lives in Scaleway Key Manager and never leaves it.
- The state store contains only KMS-ciphertext; losing it does not expose the
  unseal keys.
- Scope the Scaleway API key's IAM policy to encrypt/decrypt on the single KEK.
- The root token is wrapped and stored for break-glass recovery; treat the KMS
  key and the API credential as the crown jewels and audit their use.

## License

MIT. See [LICENSE](LICENSE).
