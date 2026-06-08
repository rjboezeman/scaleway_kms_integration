// Package store persists the KMS-wrapped Vault unseal material so the
// unsealer is stateless and can recover after a restart. The stored blobs are
// ciphertext only — useless without access to the Scaleway KMS key that wraps
// each envelope data key.
package store

import (
	"context"
	"errors"
)

// ErrNotFound is returned by Load when no document has been persisted yet.
var ErrNotFound = errors.New("store: no unseal material found")

// Blob is the serializable form of a single KMS-wrapped envelope blob.
type Blob struct {
	Ciphertext []byte `json:"ciphertext"`
	Iv         []byte `json:"iv"`
	WrappedKey []byte `json:"wrapped_key"`
	KeyID      string `json:"key_id"`
}

// Document is the persisted record: the wrapped unseal key shares plus the
// wrapped root token (the root token is kept for break-glass retrieval).
type Document struct {
	UnsealKeys []Blob `json:"unseal_keys"`
	RootToken  Blob   `json:"root_token"`
	CreatedAt  string `json:"created_at"`
}

// Store loads and saves the unseal document. Implementations must return
// ErrNotFound (not a nil document) when nothing has been persisted.
type Store interface {
	Load(ctx context.Context) (*Document, error)
	Save(ctx context.Context, doc *Document) error
}
