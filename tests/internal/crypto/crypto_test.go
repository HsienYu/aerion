package crypto_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	aerioncrypto "github.com/hkdb/aerion/internal/crypto"
)

const testSaltSize = 32
const testLegacyKeySize = 32

func TestNewEncryptorCreatesSaltOnlyKeyFile(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	encryptor, err := aerioncrypto.NewEncryptor(dataDir)
	if err != nil {
		t.Fatalf("NewEncryptor() returned error: %v", err)
	}
	if encryptor == nil {
		t.Fatal("NewEncryptor() returned nil encryptor")
	}

	keyPath := filepath.Join(dataDir, "device.key")
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("failed to read key file: %v", err)
	}
	if len(keyData) != testSaltSize {
		t.Fatalf("key file length = %d, want %d (salt-only)", len(keyData), testSaltSize)
	}

	ciphertext, err := encryptor.Encrypt("secret")
	if err != nil {
		t.Fatalf("Encrypt() returned error: %v", err)
	}
	plaintext, err := encryptor.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decrypt() returned error: %v", err)
	}
	if plaintext != "secret" {
		t.Fatalf("Decrypt(Encrypt(secret)) = %q, want %q", plaintext, "secret")
	}
}

func TestNewEncryptorMigratesLegacySaltPlusKeyFileToSaltOnly(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	keyPath := filepath.Join(dataDir, "device.key")

	salt := bytes.Repeat([]byte{0x2A}, testSaltSize)
	legacyDerivedKeyBytes := bytes.Repeat([]byte{0x7F}, testLegacyKeySize)
	legacyData := append(append([]byte{}, salt...), legacyDerivedKeyBytes...)
	if err := os.WriteFile(keyPath, legacyData, 0o600); err != nil {
		t.Fatalf("failed to write legacy key file: %v", err)
	}

	_, err := aerioncrypto.NewEncryptor(dataDir)
	if err != nil {
		t.Fatalf("NewEncryptor() returned error: %v", err)
	}

	migratedData, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("failed to read migrated key file: %v", err)
	}
	if len(migratedData) != testSaltSize {
		t.Fatalf("migrated key file length = %d, want %d", len(migratedData), testSaltSize)
	}
	if !bytes.Equal(migratedData, salt) {
		t.Fatalf("migrated key file did not preserve salt bytes")
	}
}
