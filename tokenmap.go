package wick

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// TokenEntry records a single redacted value and its replacement.
type TokenEntry struct {
	Original    string `json:"original"`
	Replacement string `json:"replacement"`
	Category    string `json:"category"`
	RuleID      string `json:"rule_id"`
	Count       int    `json:"count"`
}

// TokenMap holds the mapping from replacement tokens back to original values.
// It is produced by Dehydrate and consumed by Rehydrate.
type TokenMap struct {
	entries map[string]*TokenEntry // keyed by replacement token
}

// NewTokenMap returns a TokenMap that holds a copy of entries. The map is
// keyed by replacement, so when two entries have the same Replacement, the
// later entry replaces the earlier one.
func NewTokenMap(entries []TokenEntry) TokenMap {
	tm := TokenMap{entries: make(map[string]*TokenEntry, len(entries))}
	for _, e := range entries {
		tm.entries[e.Replacement] = &e
	}
	return tm
}

// Entries returns a copy of the entries of tm, in no fixed order. The
// entries hold the plaintext original values, so treat them as sensitive.
func (tm TokenMap) Entries() []TokenEntry {
	out := make([]TokenEntry, 0, len(tm.entries))
	for _, e := range tm.entries {
		if e != nil {
			out = append(out, *e)
		}
	}
	return out
}

// GenerateKey generates a random 256-bit AES key, returning it as a
// base64-encoded string suitable for use with Dehydrate and Rehydrate.
func GenerateKey() (string, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", fmt.Errorf("generating key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

// DecodeKey decodes a base64-encoded key string into raw bytes.
func DecodeKey(encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decoding key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("key must be 256 bits (32 bytes), got %d", len(key))
	}
	return key, nil
}

// SaveTokenMap encrypts the token map with AES-256-GCM and writes it to path
// with mode 0600. It replaces an existing file only after the write succeeds.
func SaveTokenMap(tm TokenMap, key []byte, path string) error {
	if len(key) != 32 {
		return fmt.Errorf("key must be 256 bits (32 bytes), got %d", len(key))
	}
	data, err := json.Marshal(tm.entries)
	if err != nil {
		return fmt.Errorf("marshaling token map: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("creating cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("creating GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generating nonce: %w", err)
	}

	ciphertext := gcm.Seal(nonce, nonce, data, nil)

	// Write to a temporary file and rename it, so that a failed write does not
	// destroy an existing token map.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wick-tokens-*")
	if err != nil {
		return fmt.Errorf("writing token file: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(ciphertext); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing token file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing token file: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("writing token file: %w", err)
	}
	return nil
}

// LoadTokenMap reads and decrypts a token map file produced by SaveTokenMap.
func LoadTokenMap(key []byte, path string) (TokenMap, error) {
	if len(key) != 32 {
		return TokenMap{}, fmt.Errorf("key must be 256 bits (32 bytes), got %d", len(key))
	}
	ciphertext, err := readTokenFile(path)
	if err != nil {
		return TokenMap{}, fmt.Errorf("reading token file: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return TokenMap{}, fmt.Errorf("creating cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return TokenMap{}, fmt.Errorf("creating GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return TokenMap{}, fmt.Errorf("token file too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return TokenMap{}, fmt.Errorf("decrypting token map (wrong key?): %w", err)
	}

	var entries map[string]*TokenEntry
	if err := json.Unmarshal(plaintext, &entries); err != nil {
		return TokenMap{}, fmt.Errorf("parsing token map: %w", err)
	}
	for token, e := range entries {
		if e == nil {
			return TokenMap{}, fmt.Errorf("parsing token map: the entry for %q is null", token)
		}
	}
	return TokenMap{entries: entries}, nil
}

// maxTokenFileBytes is the largest token map file that LoadTokenMap reads.
var maxTokenFileBytes int64 = 256 << 20

func readTokenFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxTokenFileBytes {
		return nil, fmt.Errorf("the file is larger than %d bytes", maxTokenFileBytes)
	}
	return data, nil
}
