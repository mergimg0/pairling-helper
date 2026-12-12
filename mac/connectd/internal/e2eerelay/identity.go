package e2eerelay

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const identityFileName = "e2ee-identity.json"

// Identity holds the Mac's persistent X25519 keypair and stream registration
// token used by connectd for the 256 KB E2EE reverse-stream relay.
type Identity struct {
	PrivateKey   *ecdh.PrivateKey
	PublicKeyB64 string
	StreamToken  string
}

type persistedIdentity struct {
	SchemaVersion int    `json:"schema_version"`
	PrivateKeyB64 string `json:"private_key_b64"`
	PublicKeyB64  string `json:"public_key_b64"`
	StreamToken   string `json:"stream_token"`
}

// LoadOrCreateIdentity loads `<dir>/e2ee-identity.json` or generates and
// atomically persists a new 0600 X25519 identity when absent.
func LoadOrCreateIdentity(dir string) (*Identity, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil, errors.New("e2ee identity directory is required")
	}
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("create e2ee identity dir: %w", err)
	}
	path := filepath.Join(cleanDir, identityFileName)
	if raw, err := os.ReadFile(path); err == nil {
		if id, parseErr := decodePersistedIdentity(raw); parseErr == nil {
			return id, nil
		}
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate x25519 key: %w", err)
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("generate stream token: %w", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	tokenHex := hex.EncodeToString(tokenBytes)

	payload := persistedIdentity{
		SchemaVersion: 1,
		PrivateKeyB64: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKeyB64:  pubB64,
		StreamToken:   tokenHex,
	}
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	encoded = append(encoded, '\n')

	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("write e2ee identity temp: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("commit e2ee identity: %w", err)
	}
	return &Identity{
		PrivateKey:   priv,
		PublicKeyB64: pubB64,
		StreamToken:  tokenHex,
	}, nil
}

func decodePersistedIdentity(raw []byte) (*Identity, error) {
	var stored persistedIdentity
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, err
	}
	privBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(stored.PrivateKeyB64))
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(stored.StreamToken)
	if len(token) < 16 {
		return nil, errors.New("stored stream token too short")
	}
	pubB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	return &Identity{
		PrivateKey:   priv,
		PublicKeyB64: pubB64,
		StreamToken:  token,
	}, nil
}
