// Command unsealer is a Vault auto-unseal controller backed by Scaleway Key
// Manager. It keeps a Shamir-sealed Vault unsealed by wrapping the unseal key
// shares with a Scaleway KMS key and unsealing on demand, so stock Vault runs
// unattended on infrastructure that has no native Vault KMS seal.
//
// Configuration is entirely via environment variables:
//
//	VAULT_ADDR            Vault address (also honours standard VAULT_* TLS vars)
//	SCW_ACCESS_KEY        Scaleway API access key (KMS encrypt/decrypt)
//	SCW_SECRET_KEY        Scaleway API secret key
//	SCW_DEFAULT_REGION    Scaleway region of the KMS key (default fr-par)
//	SCW_DEFAULT_PROJECT_ID Scaleway project of the KMS key (optional)
//	SCW_KMS_KEY_ID        Scaleway Key Manager key id (required)
//	UNSEAL_SHARES         Shamir key shares to generate on init (default 1)
//	UNSEAL_THRESHOLD      Shamir threshold (default 1)
//	POLL_INTERVAL         reconcile interval (default 10s)
//	STORE_BACKEND         "kube" (default) or "file"
//	STORE_NAMESPACE       Kubernetes namespace for the state Secret (kube)
//	STORE_SECRET_NAME     Kubernetes Secret name (kube, default vault-unseal-keys)
//	STORE_FILE_PATH       path to the state file (file backend)
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rjboezeman/scaleway_kms_integration/internal/store"
	"github.com/rjboezeman/scaleway_kms_integration/internal/unsealer"
	"github.com/rjboezeman/scaleway_kms_integration/internal/vaultclient"
	"github.com/rjboezeman/scaleway_kms_integration/pkg/scalewaykms"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, log); err != nil && ctx.Err() == nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, log *slog.Logger) error {
	// One target per Vault node. VAULT_UNSEAL_ADDRS (comma-separated) lists every
	// HA pod; the first is the bootstrap node (the only one ever initialized).
	// Falls back to VAULT_ADDR for a single-node deployment.
	addrs := splitNonEmpty(envOr("VAULT_UNSEAL_ADDRS", os.Getenv("VAULT_ADDR")))
	if len(addrs) == 0 {
		return fmt.Errorf("set VAULT_ADDR or VAULT_UNSEAL_ADDRS")
	}
	targets := make([]*vaultclient.Client, 0, len(addrs))
	for _, addr := range addrs {
		c, err := vaultclient.New(addr)
		if err != nil {
			return err
		}
		targets = append(targets, c)
	}

	kms := scalewaykms.NewWrapper()
	if _, err := kms.SetConfig(ctx); err != nil {
		return fmt.Errorf("configuring Scaleway KMS wrapper: %w", err)
	}

	st, err := buildStore(log)
	if err != nil {
		return err
	}

	cfg := unsealer.Config{
		Shares:       envInt("UNSEAL_SHARES", 1),
		Threshold:    envInt("UNSEAL_THRESHOLD", 1),
		PollInterval: envDuration("POLL_INTERVAL", 10*time.Second),
	}
	if cfg.Threshold > cfg.Shares {
		return fmt.Errorf("UNSEAL_THRESHOLD (%d) cannot exceed UNSEAL_SHARES (%d)", cfg.Threshold, cfg.Shares)
	}

	log.Info("starting unsealer",
		"poll_interval", cfg.PollInterval,
		"shares", cfg.Shares,
		"threshold", cfg.Threshold,
		"store", envOr("STORE_BACKEND", "kube"),
		"targets", len(targets),
	)
	return unsealer.New(targets, kms, st, cfg, log).Run(ctx)
}

func buildStore(log *slog.Logger) (store.Store, error) {
	switch backend := envOr("STORE_BACKEND", "kube"); backend {
	case "kube":
		ns := os.Getenv("STORE_NAMESPACE")
		if ns == "" {
			return nil, fmt.Errorf("STORE_NAMESPACE is required for the kube store backend")
		}
		name := envOr("STORE_SECRET_NAME", "vault-unseal-keys")
		return store.NewKubeSecretStore(ns, name)
	case "file":
		path := os.Getenv("STORE_FILE_PATH")
		if path == "" {
			return nil, fmt.Errorf("STORE_FILE_PATH is required for the file store backend")
		}
		log.Warn("using file store backend; intended for local development only", "path", path)
		return store.NewFileStore(path), nil
	default:
		return nil, fmt.Errorf("unknown STORE_BACKEND %q (want \"kube\" or \"file\")", backend)
	}
}

// splitNonEmpty splits a comma-separated list, trimming spaces and dropping
// empty entries.
func splitNonEmpty(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func envDuration(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}
