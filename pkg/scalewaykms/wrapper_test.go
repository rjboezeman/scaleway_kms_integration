package scalewaykms

import (
	"bytes"
	"context"
	"errors"
	"testing"

	key_manager "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
)

// fakeKMS is a reversible stand-in for Scaleway Key Manager: "encryption" is a
// recognisable, non-identity transform so the round-trip test is meaningful
// without real credentials.
type fakeKMS struct {
	encryptCalls int
	decryptCalls int
}

var fakePrefix = []byte("scw-kms:")

func (f *fakeKMS) Encrypt(req *key_manager.EncryptRequest, _ ...scw.RequestOption) (*key_manager.EncryptResponse, error) {
	f.encryptCalls++
	if req.KeyID == "" {
		return nil, errors.New("missing key id")
	}
	ct := append(append([]byte{}, fakePrefix...), req.Plaintext...)
	return &key_manager.EncryptResponse{KeyID: req.KeyID, Ciphertext: ct}, nil
}

func (f *fakeKMS) Decrypt(req *key_manager.DecryptRequest, _ ...scw.RequestOption) (*key_manager.DecryptResponse, error) {
	f.decryptCalls++
	if !bytes.HasPrefix(req.Ciphertext, fakePrefix) {
		return nil, errors.New("not a fakeKMS ciphertext")
	}
	pt := append([]byte{}, req.Ciphertext[len(fakePrefix):]...)
	return &key_manager.DecryptResponse{KeyID: req.KeyID, Plaintext: pt}, nil
}

func newTestWrapper(client kmsAPI) *Wrapper {
	return &Wrapper{client: client, keyID: "11111111-1111-1111-1111-111111111111", region: scw.RegionFrPar}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	ctx := context.Background()
	fake := &fakeKMS{}
	w := newTestWrapper(fake)

	plaintext := []byte("a-vault-unseal-key-share-base64==")

	blob, err := w.Encrypt(ctx, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(blob.Ciphertext, plaintext) {
		t.Fatal("ciphertext equals plaintext; envelope encryption did not run")
	}
	if blob.KeyInfo == nil || len(blob.KeyInfo.WrappedKey) == 0 {
		t.Fatal("blob missing wrapped data key")
	}
	if blob.KeyInfo.KeyId != w.keyID {
		t.Fatalf("blob key id = %q, want %q", blob.KeyInfo.KeyId, w.keyID)
	}
	if fake.encryptCalls != 1 {
		t.Fatalf("KMS Encrypt called %d times, want 1", fake.encryptCalls)
	}

	got, err := w.Decrypt(ctx, blob)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch: got %q, want %q", got, plaintext)
	}
	if fake.decryptCalls != 1 {
		t.Fatalf("KMS Decrypt called %d times, want 1", fake.decryptCalls)
	}
}

func TestDecryptRejectsNilBlob(t *testing.T) {
	w := newTestWrapper(&fakeKMS{})
	if _, err := w.Decrypt(context.Background(), nil); err == nil {
		t.Fatal("expected error decrypting nil blob")
	}
}

func TestEncryptRejectsUnconfigured(t *testing.T) {
	w := NewWrapper() // no client
	if _, err := w.Encrypt(context.Background(), []byte("x")); err == nil {
		t.Fatal("expected error encrypting with unconfigured wrapper")
	}
}

func TestType(t *testing.T) {
	typ, err := NewWrapper().Type(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if typ != WrapperTypeScalewayKms {
		t.Fatalf("Type = %q, want %q", typ, WrapperTypeScalewayKms)
	}
}
