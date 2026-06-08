// Package scalewaykms implements the go-kms-wrapping v2 Wrapper interface on
// top of Scaleway Key Manager (KMS).
//
// It uses envelope encryption: each Encrypt generates a local AES-GCM data
// key, encrypts the plaintext with it, and then wraps that data key with a
// Scaleway Key Manager key (the KEK). The KEK never leaves Scaleway — only
// encrypt/decrypt calls cross the wire — so revoking the IAM credential or the
// key disables decryption everywhere it is used.
//
// Scaleway Key Manager can encrypt payloads up to 64 kB directly, but
// envelope encryption is used regardless so the wrapper is a faithful drop-in
// for any go-kms-wrapping consumer (e.g. Vault's auto-unseal seal) and is not
// bounded by that limit.
package scalewaykms

import (
	"context"
	"errors"
	"fmt"
	"os"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	key_manager "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
)

// WrapperTypeScalewayKms is the go-kms-wrapping type reported by this wrapper.
const WrapperTypeScalewayKms wrapping.WrapperType = "scalewaykms"

// EnvelopeAESGCMEncrypt is the mechanism id stored in KeyInfo for blobs
// produced by this wrapper (local AES-GCM data key, KEK-wrapped by Scaleway
// Key Manager). It lets a reader recognise this wrapper's envelope format.
const EnvelopeAESGCMEncrypt uint64 = 1

// kmsAPI is the subset of the Scaleway Key Manager client this wrapper needs.
// *key_manager.API satisfies it; tests inject a fake.
type kmsAPI interface {
	Encrypt(req *key_manager.EncryptRequest, opts ...scw.RequestOption) (*key_manager.EncryptResponse, error)
	Decrypt(req *key_manager.DecryptRequest, opts ...scw.RequestOption) (*key_manager.DecryptResponse, error)
}

// Wrapper wraps and unwraps data using a Scaleway Key Manager key.
type Wrapper struct {
	client kmsAPI
	keyID  string
	region scw.Region
}

var _ wrapping.Wrapper = (*Wrapper)(nil)

// NewWrapper returns an unconfigured Wrapper. Call SetConfig before use.
func NewWrapper() *Wrapper {
	return &Wrapper{}
}

// Type implements wrapping.Wrapper.
func (w *Wrapper) Type(context.Context) (wrapping.WrapperType, error) {
	return WrapperTypeScalewayKms, nil
}

// KeyId implements wrapping.Wrapper and returns the configured KEK id.
func (w *Wrapper) KeyId(context.Context) (string, error) {
	return w.keyID, nil
}

// SetConfig configures the wrapper. Values are resolved from (in order of
// precedence) WithKeyId / WithConfigMap options, then environment variables:
//
//	key_id      SCALEWAY_KMS_KEY_ID / SCW_KMS_KEY_ID   (required)
//	region      SCW_DEFAULT_REGION                     (default fr-par)
//	access_key  SCW_ACCESS_KEY                         (required unless client injected)
//	secret_key  SCW_SECRET_KEY                         (required unless client injected)
//	project_id  SCW_DEFAULT_PROJECT_ID                 (optional)
func (w *Wrapper) SetConfig(_ context.Context, opt ...wrapping.Option) (*wrapping.WrapperConfig, error) {
	opts, err := wrapping.GetOpts(opt...)
	if err != nil {
		return nil, err
	}
	cfg := opts.WithConfigMap

	get := func(key string, envs ...string) string {
		if cfg != nil {
			if v, ok := cfg[key]; ok && v != "" {
				return v
			}
		}
		for _, e := range envs {
			if v := os.Getenv(e); v != "" {
				return v
			}
		}
		return ""
	}

	keyID := opts.WithKeyId
	if keyID == "" {
		keyID = get("key_id", "SCALEWAY_KMS_KEY_ID", "SCW_KMS_KEY_ID")
	}
	if keyID == "" {
		return nil, errors.New("scalewaykms: key_id is required")
	}

	regionStr := get("region", "SCW_DEFAULT_REGION", "SCALEWAY_REGION")
	if regionStr == "" {
		regionStr = "fr-par"
	}
	region, err := scw.ParseRegion(regionStr)
	if err != nil {
		return nil, fmt.Errorf("scalewaykms: invalid region %q: %w", regionStr, err)
	}

	// A client may have been injected (tests); only build one if absent.
	if w.client == nil {
		accessKey := get("access_key", "SCW_ACCESS_KEY", "SCALEWAY_ACCESS_KEY")
		secretKey := get("secret_key", "SCW_SECRET_KEY", "SCALEWAY_SECRET_KEY")
		if accessKey == "" || secretKey == "" {
			return nil, errors.New("scalewaykms: access_key and secret_key are required")
		}
		clientOpts := []scw.ClientOption{
			scw.WithAuth(accessKey, secretKey),
			scw.WithDefaultRegion(region),
		}
		if pid := get("project_id", "SCW_DEFAULT_PROJECT_ID"); pid != "" {
			clientOpts = append(clientOpts, scw.WithDefaultProjectID(pid))
		}
		client, err := scw.NewClient(clientOpts...)
		if err != nil {
			return nil, fmt.Errorf("scalewaykms: creating Scaleway client: %w", err)
		}
		w.client = key_manager.NewAPI(client)
	}

	w.keyID = keyID
	w.region = region

	wc := new(wrapping.WrapperConfig)
	wc.Metadata = map[string]string{
		"key_id": w.keyID,
		"region": w.region.String(),
	}
	return wc, nil
}

// Encrypt envelope-encrypts plaintext, wrapping the data key with the KEK.
func (w *Wrapper) Encrypt(_ context.Context, plaintext []byte, opt ...wrapping.Option) (*wrapping.BlobInfo, error) {
	if plaintext == nil {
		return nil, errors.New("scalewaykms: plaintext is nil")
	}
	if w.client == nil {
		return nil, errors.New("scalewaykms: wrapper not configured")
	}

	env, err := wrapping.EnvelopeEncrypt(plaintext, opt...)
	if err != nil {
		return nil, fmt.Errorf("scalewaykms: envelope encrypt: %w", err)
	}

	resp, err := w.client.Encrypt(&key_manager.EncryptRequest{
		Region:    w.region,
		KeyID:     w.keyID,
		Plaintext: env.Key,
	})
	if err != nil {
		return nil, fmt.Errorf("scalewaykms: wrapping data key: %w", err)
	}

	return &wrapping.BlobInfo{
		Ciphertext: env.Ciphertext,
		Iv:         env.Iv,
		KeyInfo: &wrapping.KeyInfo{
			Mechanism:  EnvelopeAESGCMEncrypt,
			KeyId:      w.keyID,
			WrappedKey: resp.Ciphertext,
		},
	}, nil
}

// Decrypt unwraps the data key with the KEK and envelope-decrypts the blob.
func (w *Wrapper) Decrypt(_ context.Context, in *wrapping.BlobInfo, opt ...wrapping.Option) ([]byte, error) {
	if in == nil {
		return nil, errors.New("scalewaykms: blob is nil")
	}
	if in.KeyInfo == nil {
		return nil, errors.New("scalewaykms: blob is missing key info")
	}
	if w.client == nil {
		return nil, errors.New("scalewaykms: wrapper not configured")
	}

	// Decrypt against the key recorded at encrypt time so re-keying the wrapper
	// to a new KEK id doesn't strand older blobs.
	resp, err := w.client.Decrypt(&key_manager.DecryptRequest{
		Region:     w.region,
		KeyID:      in.KeyInfo.KeyId,
		Ciphertext: in.KeyInfo.WrappedKey,
	})
	if err != nil {
		return nil, fmt.Errorf("scalewaykms: unwrapping data key: %w", err)
	}

	plaintext, err := wrapping.EnvelopeDecrypt(&wrapping.EnvelopeInfo{
		Key:        resp.Plaintext,
		Iv:         in.Iv,
		Ciphertext: in.Ciphertext,
	}, opt...)
	if err != nil {
		return nil, fmt.Errorf("scalewaykms: envelope decrypt: %w", err)
	}
	return plaintext, nil
}
