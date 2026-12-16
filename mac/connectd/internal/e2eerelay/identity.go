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
// atomically persists a new 0600 X25519 identity only when the file does not
// exist. Any read, permission, or decode failure fails closed without rotating
// or overwriting an existing identity file.
func LoadOrCreateIdentity(dir string) (*Identity, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil, errors.New("e2ee identity directory is required")
	}
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("create e2ee identity dir: %w", err)
	}
	path := filepath.Join(cleanDir, identityFileName)
	raw, err := os.ReadFile(path)
	if err == nil {
		id, parseErr := decodePersistedIdentity(raw)
		if parseErr != nil {
			return nil, fmt.Errorf("decode e2ee identity %s: %w", path, parseErr)
		}
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read e2ee identity %s: %w", path, err)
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

	if err := writeFileAtomic0600(cleanDir, path, ".e2ee-identity-*.tmp", encoded); err != nil {
		return nil, fmt.Errorf("persist e2ee identity: %w", err)
	}
	return &Identity{
		PrivateKey:   priv,
		PublicKeyB64: pubB64,
		StreamToken:  tokenHex,
	}, nil
}

func writeFileAtomic0600(dir, targetPath, pattern string, data []byte) error {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync parent dir: %w", err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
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
