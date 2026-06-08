// Package unsealer reconciles one or more Vault servers towards "unsealed": it
// initializes a fresh Vault (wrapping the resulting unseal material with
// Scaleway KMS and persisting it), and unseals a sealed-but-initialized Vault
// by unwrapping that material on demand.
//
// For an HA Raft cluster it is given every node's address. Exactly one node —
// the first (bootstrap) target — is ever initialized; the rest join the cluster
// via Vault's retry_join and are only unsealed once they report initialized.
// This keeps init single-writer and avoids Raft split-brain.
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

// Unsealer wires together one or more Vault clients, the Scaleway KMS wrapper,
// and a persistence store. targets[0] is the bootstrap node (the only one ever
// initialized).
type Unsealer struct {
	targets []*vaultclient.Client
	kms     *scalewaykms.Wrapper
	store   store.Store
	cfg     Config
	log     *slog.Logger
}

// New constructs an Unsealer. The first target is the bootstrap node.
func New(targets []*vaultclient.Client, kms *scalewaykms.Wrapper, st store.Store, cfg Config, log *slog.Logger) *Unsealer {
	return &Unsealer{targets: targets, kms: kms, store: st, cfg: cfg, log: log}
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

// reconcile sweeps every target once. Errors are collected per-node and logged
// so one unreachable node doesn't stop the others; the first error is returned
// to surface trouble without aborting the sweep.
func (u *Unsealer) reconcile(ctx context.Context) error {
	var firstErr error
	for i, c := range u.targets {
		if err := u.reconcileOne(ctx, c, i == 0); err != nil {
			u.log.Error("reconcile failed", "addr", c.Addr(), "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (u *Unsealer) reconcileOne(ctx context.Context, c *vaultclient.Client, bootstrap bool) error {
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	switch {
	case !st.Initialized:
		if bootstrap {
			return u.initialize(ctx, c)
		}
		// A follower that hasn't joined the Raft cluster yet (retry_join is still
		// in progress). Leave it alone; it will report initialized once joined,
		// and we unseal it then. Initializing it here would fork the cluster.
		u.log.Info("waiting for node to join the cluster", "addr", c.Addr())
		return nil
	case st.Sealed:
		u.log.Info("node is sealed, unsealing", "addr", c.Addr())
		return u.unseal(ctx, c)
	default:
		return nil
	}
}

func (u *Unsealer) initialize(ctx context.Context, c *vaultclient.Client) error {
	// If material already exists, an uninitialized Vault means a fresh/replaced
	// backend whose state won't match our keys. Refuse to clobber and surface
	// it for an operator rather than minting a second, conflicting root.
	if _, err := u.store.Load(ctx); err == nil {
		return errors.New("vault reports uninitialized but stored unseal material exists; refusing to re-initialize (manual intervention required)")
	} else if !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("checking store before init: %w", err)
	}

	u.log.Info("initializing vault", "addr", c.Addr(), "shares", u.cfg.Shares, "threshold", u.cfg.Threshold)
	res, err := c.Init(ctx, u.cfg.Shares, u.cfg.Threshold)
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
	u.log.Info("vault initialized; unseal material wrapped and persisted", "addr", c.Addr())

	return u.unsealWithDoc(ctx, c, doc)
}

func (u *Unsealer) unseal(ctx context.Context, c *vaultclient.Client) error {
	doc, err := u.store.Load(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return errors.New("vault is sealed but no stored unseal material is available")
	}
	if err != nil {
		return err
	}
	return u.unsealWithDoc(ctx, c, doc)
}

func (u *Unsealer) unsealWithDoc(ctx context.Context, c *vaultclient.Client, doc *store.Document) error {
	for i, b := range doc.UnsealKeys {
		share, err := u.kms.Decrypt(ctx, fromStoreBlob(b))
		if err != nil {
			return fmt.Errorf("unwrapping unseal key share %d: %w", i, err)
		}
		sealed, err := c.Unseal(ctx, string(share))
		if err != nil {
			return fmt.Errorf("submitting unseal key share %d: %w", i, err)
		}
		if !sealed {
			u.log.Info("node unsealed", "addr", c.Addr())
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
