package wick

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func sealTokenFile(t *testing.T, key []byte, body string) string {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "tokens.enc")
	if err := os.WriteFile(path, gcm.Seal(nonce, nonce, []byte(body), nil), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func randomFileKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestLoadTokenMapRejectsNullEntry(t *testing.T) {
	key := randomFileKey(t)
	path := sealTokenFile(t, key, `{"[RULE-1]":null}`)
	if _, err := LoadTokenMap(key, path); err == nil {
		t.Fatal("LoadTokenMap accepted a null entry")
	}
	tm := TokenMap{entries: map[string]*TokenEntry{"[RULE-1]": nil}}
	if got := tm.Entries(); len(got) != 0 {
		t.Errorf("Entries returned %+v for a null entry", got)
	}
}

func TestLoadTokenMapSizeLimit(t *testing.T) {
	key := randomFileKey(t)
	path := sealTokenFile(t, key, `{}`)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	old := maxTokenFileBytes
	t.Cleanup(func() { maxTokenFileBytes = old })

	maxTokenFileBytes = info.Size()
	if _, err := LoadTokenMap(key, path); err != nil {
		t.Fatalf("LoadTokenMap rejected a file at the size limit: %v", err)
	}
	maxTokenFileBytes = info.Size() - 1
	if _, err := LoadTokenMap(key, path); err == nil {
		t.Fatal("LoadTokenMap accepted a file over the size limit")
	}
}
