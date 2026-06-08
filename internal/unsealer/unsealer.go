// Package unsealer reconciles a Vault server towards "unsealed": it
// initializes a fresh Vault (wrapping the resulting unseal material with
// Scaleway KMS and persisting it), and unseals a sealed-but-initialized Vault
// by unwrapping that material on demand.
package unsealer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"

	"github.com/rjboezeman/scaleway_kms_integration/internal/store"
	"github.com/rjboezeman/scaleway_kms_integration/internal/vaultclient"
	"github.com/rjboezeman/scaleway_kms_integration/pkg/scalewaykms"
)

// Config tunes the unsealer.
type Config struct {
	Shares       int
	Threshold    int
	PollInterval time.Duration
}

// Unsealer wires together a Vault client, the Scaleway KMS wrapper, and a
// persistence store.
type Unsealer struct {
	vault *vaultclient.Client
	kms   *scalewaykms.Wrapper
	store store.Store
	cfg   Config
	log   *slog.Logger
}

// New constructs an Unsealer.
func New(vault *vaultclient.Client, kms *scalewaykms.Wrapper, st store.Store, cfg Config, log *slog.Logger) *Unsealer {
	return &Unsealer{vault: vault, kms: kms, store: st, cfg: cfg, log: log}
}

// Run reconciles once immediately, then on every tick until ctx is cancelled.
// Reconcile errors are logged and retried on the next tick rather than being
// fatal, so a transient Vault or KMS outage doesn't kill the controller.
func (u *Unsealer) Run(ctx context.Context) error {
	ticker := time.NewTicker(u.cfg.PollInterval)
	defer ticker.Stop()

	for {
		if err := u.reconcile(ctx); err != nil {
			u.log.Error("reconcile failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (u *Unsealer) reconcile(ctx context.Context) error {
	st, err := u.vault.Status(ctx)
	if err != nil {
		return err
	}
	switch {
	case !st.Initialized:
		return u.initialize(ctx)
	case st.Sealed:
		u.log.Info("vault is sealed, unsealing")
		return u.unseal(ctx)
	default:
		return nil
	}
}

func (u *Unsealer) initialize(ctx context.Context) error {
	// If material already exists, an uninitialized Vault means a fresh/replaced
	// backend whose state won't match our keys. Refuse to clobber and surface
	// it for an operator rather than minting a second, conflicting root.
	if _, err := u.store.Load(ctx); err == nil {
		return errors.New("vault reports uninitialized but stored unseal material exists; refusing to re-initialize (manual intervention required)")
	} else if !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("checking store before init: %w", err)
	}

	u.log.Info("initializing vault", "shares", u.cfg.Shares, "threshold", u.cfg.Threshold)
	res, err := u.vault.Init(ctx, u.cfg.Shares, u.cfg.Threshold)
	if err != nil {
		return err
	}

	doc := &store.Document{CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	for i, share := range res.UnsealKeysB64 {
		blob, err := u.kms.Encrypt(ctx, []byte(share))
		if err != nil {
			return fmt.Errorf("wrapping unseal key share %d: %w", i, err)
		}
		doc.UnsealKeys = append(doc.UnsealKeys, toStoreBlob(blob))
	}
	rootBlob, err := u.kms.Encrypt(ctx, []byte(res.RootToken))
	if err != nil {
		return fmt.Errorf("wrapping root token: %w", err)
	}
	doc.RootToken = toStoreBlob(rootBlob)

	if err := u.store.Save(ctx, doc); err != nil {
		return fmt.Errorf("persisting unseal material: %w", err)
	}
	u.log.Info("vault initialized; unseal material wrapped and persisted")

	return u.unsealWithDoc(ctx, doc)
}

func (u *Unsealer) unseal(ctx context.Context) error {
	doc, err := u.store.Load(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("vault is sealed but no stored unseal material is available")
	}
	if err != nil {
		return err
	}
	return u.unsealWithDoc(ctx, doc)
}

func (u *Unsealer) unsealWithDoc(ctx context.Context, doc *store.Document) error {
	for i, b := range doc.UnsealKeys {
		share, err := u.kms.Decrypt(ctx, fromStoreBlob(b))
		if err != nil {
			return fmt.Errorf("unwrapping unseal key share %d: %w", i, err)
		}
		sealed, err := u.vault.Unseal(ctx, string(share))
		if err != nil {
			return fmt.Errorf("submitting unseal key share %d: %w", i, err)
		}
		if !sealed {
			u.log.Info("vault unsealed")
			return nil
		}
	}
	return nil
}

func toStoreBlob(b *wrapping.BlobInfo) store.Blob {
	sb := store.Blob{Ciphertext: b.Ciphertext, Iv: b.Iv}
	if b.KeyInfo != nil {
		sb.WrappedKey = b.KeyInfo.WrappedKey
		sb.KeyID = b.KeyInfo.KeyId
	}
	return sb
}

func fromStoreBlob(b store.Blob) *wrapping.BlobInfo {
	return &wrapping.BlobInfo{
		Ciphertext: b.Ciphertext,
		Iv:         b.Iv,
		KeyInfo: &wrapping.KeyInfo{
			Mechanism:  scalewaykms.EnvelopeAESGCMEncrypt,
			KeyId:      b.KeyID,
			WrappedKey: b.WrappedKey,
		},
	}
}
