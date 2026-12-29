package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
)

// GenerateAccountKeyPEM returns a new P-256 ACME account key as PKCS#8 PEM.
// The orchestrator persists it once (dataperms.Dir.OpenOrCreateRegularWith)
// and reuses it across restarts, so renewals continue under one registered
// ACME account (lego registers idempotently against an existing key). This is
// the orchestrator's ACME identity, distinct from the per-certificate keys.
func GenerateAccountKeyPEM() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tls: generating ACME account key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("tls: marshaling ACME account key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// LoadAccountKeyFile parses the ACME account key from an already opened file.
func LoadAccountKeyFile(file *os.File) (crypto.PrivateKey, error) {
	if err := file.Chmod(0o600); err != nil {
		return nil, err
	}
	if _, err := file.Seek(0, 0); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("tls: reading account key descriptor: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("tls: account key descriptor is not valid PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("tls: parsing account key descriptor: %w", err)
	}
	return key, nil
}
