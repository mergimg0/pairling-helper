package e2eerelay

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOrCreateIdentityAtomicWrite0600AndNoTempResidue(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity fresh failed: %v", err)
	}

	target := filepath.Join(dir, identityFileName)
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat identity file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("identity file mode = %o, want 0600", perm)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") {
			t.Fatalf("unexpected temp residue file left behind: %s", entry.Name())
		}
	}

	reloaded, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity reload failed: %v", err)
	}
	if reloaded.PublicKeyB64 != first.PublicKeyB64 || reloaded.StreamToken != first.StreamToken {
		t.Fatal("reloaded identity drifted from persisted identity")
	}
}

func TestLoadOrCreateIdentityFailsClosedOnCorruptJSONWithoutRotating(t *testing.T) {
	cases := []struct {
		name    string
		corrupt func(valid []byte) []byte
	}{
		{
			name: "truncated_one_byte_corrupt_json",
			corrupt: func(valid []byte) []byte {
				mutated := append([]byte(nil), valid...)
				mutated[0] = 'X'
				return mutated
			},
		},
		{
			name: "empty_zero_byte_file",
			corrupt: func(_ []byte) []byte {
				return []byte{}
			},
		},
		{
			name: "short_stream_token_json",
			corrupt: func(_ []byte) []byte {
				return []byte(`{"schema_version":1,"private_key_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","stream_token":"short"}`)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := LoadOrCreateIdentity(dir); err != nil {
				t.Fatalf("seed identity: %v", err)
			}
			target := filepath.Join(dir, identityFileName)
			validBytes, err := os.ReadFile(target)
			if err != nil {
				t.Fatalf("read seed identity: %v", err)
			}
			corruptBytes := tc.corrupt(validBytes)
			if err := os.WriteFile(target, corruptBytes, 0o600); err != nil {
				t.Fatalf("write corrupt identity: %v", err)
			}

			got, err := LoadOrCreateIdentity(dir)
			if err == nil || got != nil {
				t.Fatalf("expected error on corrupt identity, got id=%+v err=%v", got, err)
			}
			after, readErr := os.ReadFile(target)
			if readErr != nil {
				t.Fatalf("re-read corrupt identity: %v", readErr)
			}
			if !bytes.Equal(after, corruptBytes) {
				t.Fatalf("LoadOrCreateIdentity overwrote corrupt identity file! before=%q after=%q", string(corruptBytes), string(after))
			}
		})
	}
}

func TestLoadOrCreateIdentityFailsClosedOnUnreadableFileWithoutRotating(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0000 file read permissions")
	}
	dir := t.TempDir()
	original, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("seed identity: %v", err)
	}
	target := filepath.Join(dir, identityFileName)
	if err := os.Chmod(target, 0o000); err != nil {
		t.Fatalf("chmod 0000: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(target, 0o600)
	})

	got, err := LoadOrCreateIdentity(dir)
	if err == nil || got != nil {
		t.Fatalf("expected fail-closed error on unreadable identity, got id=%+v err=%v", got, err)
	}

	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatalf("restore chmod 0600: %v", err)
	}
	reloaded, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("reload after restoring permissions failed: %v", err)
	}
	if reloaded.PublicKeyB64 != original.PublicKeyB64 || reloaded.StreamToken != original.StreamToken {
		t.Fatalf("identity was rotated despite read error: got pub=%q want pub=%q", reloaded.PublicKeyB64, original.PublicKeyB64)
	}
}

func TestLoadOrCreateIdentityFailsClosedWhenTargetIsDirectory(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, identityFileName)
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	if got, err := LoadOrCreateIdentity(dir); err == nil || got != nil {
		t.Fatalf("expected error when identity path is a directory, got id=%+v err=%v", got, err)
	}
	info, err := os.Stat(target)
	if err != nil || !info.IsDir() {
		t.Fatalf("expected target directory to remain intact, stat err=%v", err)
	}
}
