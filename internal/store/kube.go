package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// secretDataKey is the key under which the JSON document is stored in the
// Kubernetes Secret.
const secretDataKey = "unseal.json"

// KubeSecretStore persists the document in a Kubernetes Secret, making the
// unsealer stateless across restarts and reschedules.
type KubeSecretStore struct {
	client    kubernetes.Interface
	namespace string
	name      string
}

// NewKubeSecretStore builds a store backed by the Secret namespace/name. It
// uses in-cluster config when available, otherwise falls back to KUBECONFIG.
func NewKubeSecretStore(namespace, name string) (*KubeSecretStore, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		cfg, err = clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG"))
		if err != nil {
			return nil, fmt.Errorf("kube config (in-cluster and KUBECONFIG both failed): %w", err)
		}
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kube client: %w", err)
	}
	return &KubeSecretStore{client: client, namespace: namespace, name: name}, nil
}

// Load implements Store.
func (k *KubeSecretStore) Load(ctx context.Context) (*Document, error) {
	secret, err := k.client.CoreV1().Secrets(k.namespace).Get(ctx, k.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get secret %s/%s: %w", k.namespace, k.name, err)
	}
	data, ok := secret.Data[secretDataKey]
	if !ok || len(data) == 0 {
		return nil, ErrNotFound
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode secret %s/%s: %w", k.namespace, k.name, err)
	}
	return &doc, nil
}

// Save implements Store, creating the Secret if it does not yet exist.
func (k *KubeSecretStore) Save(ctx context.Context, doc *Document) error {
	data, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode document: %w", err)
	}
	secrets := k.client.CoreV1().Secrets(k.namespace)

	existing, err := secrets.Get(ctx, k.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = secrets.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: k.name, Namespace: k.namespace},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{secretDataKey: data},
		}, metav1.CreateOptions{})
		if err != nil {
			return fmt.Errorf("create secret %s/%s: %w", k.namespace, k.name, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("get secret %s/%s: %w", k.namespace, k.name, err)
	}

	if existing.Data == nil {
		existing.Data = map[string][]byte{}
	}
	existing.Data[secretDataKey] = data
	if _, err := secrets.Update(ctx, existing, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("update secret %s/%s: %w", k.namespace, k.name, err)
	}
	return nil
}
