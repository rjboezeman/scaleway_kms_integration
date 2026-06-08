// Package vaultclient is a thin wrapper over the Vault API covering only the
// operations the auto-unsealer needs: reading seal/init status, initializing a
// fresh Vault, and submitting unseal key shares.
package vaultclient

import (
	"context"
	"fmt"

	vaultapi "github.com/hashicorp/vault/api"
)

// Client talks to a single Vault server.
type Client struct {
	api  *vaultapi.Client
	addr string
}

// Status is the subset of Vault's seal state the unsealer reconciles against.
type Status struct {
	Initialized bool
	Sealed      bool
	Threshold   int
	Progress    int
}

// InitResult holds the freshly minted unseal key shares and root token.
type InitResult struct {
	UnsealKeysB64 []string
	RootToken     string
}

// New builds a client. addr overrides VAULT_ADDR when non-empty; TLS settings
// are taken from the standard VAULT_* environment variables.
func New(addr string) (*Client, error) {
	cfg := vaultapi.DefaultConfig()
	if cfg.Error != nil {
		return nil, cfg.Error
	}
	if addr != "" {
		cfg.Address = addr
	}
	api, err := vaultapi.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("vault client: %w", err)
	}
	return &Client{api: api, addr: cfg.Address}, nil
}

// Addr returns the Vault address this client targets.
func (c *Client) Addr() string { return c.addr }

// Status reports whether Vault is initialized and sealed.
func (c *Client) Status(ctx context.Context) (Status, error) {
	initialized, err := c.api.Sys().InitStatusWithContext(ctx)
	if err != nil {
		return Status{}, fmt.Errorf("init status: %w", err)
	}
	seal, err := c.api.Sys().SealStatusWithContext(ctx)
	if err != nil {
		return Status{}, fmt.Errorf("seal status: %w", err)
	}
	return Status{
		Initialized: initialized,
		Sealed:      seal.Sealed,
		Threshold:   seal.T,
		Progress:    seal.Progress,
	}, nil
}

// Init initializes a fresh Vault with the given Shamir parameters.
func (c *Client) Init(ctx context.Context, shares, threshold int) (InitResult, error) {
	resp, err := c.api.Sys().InitWithContext(ctx, &vaultapi.InitRequest{
		SecretShares:    shares,
		SecretThreshold: threshold,
	})
	if err != nil {
		return InitResult{}, fmt.Errorf("init: %w", err)
	}
	return InitResult{UnsealKeysB64: resp.KeysB64, RootToken: resp.RootToken}, nil
}

// Unseal submits one base64 key share and returns whether Vault is still
// sealed afterwards.
func (c *Client) Unseal(ctx context.Context, keyShareB64 string) (sealed bool, err error) {
	resp, err := c.api.Sys().UnsealWithContext(ctx, keyShareB64)
	if err != nil {
		return true, fmt.Errorf("unseal: %w", err)
	}
	return resp.Sealed, nil
}
