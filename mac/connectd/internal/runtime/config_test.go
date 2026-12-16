package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultStateDirUsesPairlingApplicationSupport(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "Users", "example")
	got := DefaultStateDir(home)
	want := filepath.Join(home, "Library", "Application Support", "Pairling", "connectd", "tsnet-state")
	if got != want {
		t.Fatalf("state dir = %q, want %q", got, want)
	}
}

func TestHostnameFromInstallIDIsPairlingScopedAndStable(t *testing.T) {
	got := HostnameFromInstallID("inst_abcDEF-1234567890")
	if got != "pairling-inst-abcdef" {
		t.Fatalf("hostname = %q", got)
	}
}

func TestHostnameFromInstallIDFallsBackWhenInstallIDMissing(t *testing.T) {
	got := HostnameFromInstallID("")
	if got == "" || got == "pairling-" {
		t.Fatalf("hostname fallback is empty: %q", got)
	}
}

func TestStableHostnamePersistsAcrossInstallIDChange(t *testing.T) {
	dir := t.TempDir()
	appSupport := filepath.Join(dir, "appsupport")
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(appSupport, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appSupport, "config.json"), []byte(`{"install_id":"inst_first123"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	first := StableHostname(appSupport, stateDir)
	if first == "" || first == "pairling-" {
		t.Fatalf("first hostname empty: %q", first)
	}
	// Simulated reinstall: install_id changes, but the persisted hostname must win.
	if err := os.WriteFile(filepath.Join(appSupport, "config.json"), []byte(`{"install_id":"inst_second999"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	second := StableHostname(appSupport, stateDir)
	if second != first {
		t.Fatalf("hostname changed after install_id change: %q -> %q", first, second)
	}
}

func TestStableHostnameWritesAtomically0600WithNoTempResidue(t *testing.T) {
	dir := t.TempDir()
	appSupport := filepath.Join(dir, "appsupport")
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(appSupport, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appSupport, "config.json"), []byte(`{"install_id":"inst_atomic99"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := StableHostnameE(appSupport, stateDir)
	if err != nil {
		t.Fatalf("StableHostnameE failed: %v", err)
	}
	if got != "pairling-inst-atomic" {
		t.Fatalf("hostname = %q, want pairling-inst-atomic", got)
	}

	hostnamePath := filepath.Join(stateDir, "hostname")
	info, err := os.Stat(hostnamePath)
	if err != nil {
		t.Fatalf("stat hostname: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("hostname mode = %o, want 0600", perm)
	}
	raw, err := os.ReadFile(hostnamePath)
	if err != nil {
		t.Fatalf("read hostname: %v", err)
	}
	if string(raw) != got+"\n" {
		t.Fatalf("hostname content = %q, want %q", string(raw), got+"\n")
	}

	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") {
			t.Fatalf("unexpected temp file residue in stateDir: %s", entry.Name())
		}
	}
}

func TestStableHostnameEReturnsErrorOnUnwritableStateDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0500 directory write permissions")
	}
	dir := t.TempDir()
	appSupport := filepath.Join(dir, "appsupport")
	stateDir := filepath.Join(dir, "readonly-state")
	if err := os.MkdirAll(appSupport, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(stateDir, 0o700)
	})
	if err := os.WriteFile(filepath.Join(appSupport, "config.json"), []byte(`{"install_id":"inst_ro12345"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	name, err := StableHostnameE(appSupport, stateDir)
	if err == nil {
		t.Fatalf("expected persistence error on read-only stateDir, got name=%q err=nil", name)
	}
	if name == "" {
		t.Fatal("expected fallback hostname string alongside persistence error")
	}
}

func TestStableHostnameFailsClosedOnUnreadableExistingFileWithoutOverwriting(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0000 file read permissions")
	}
	dir := t.TempDir()
	appSupport := filepath.Join(dir, "appsupport")
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(appSupport, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appSupport, "config.json"), []byte(`{"install_id":"inst_orig123"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	original, err := StableHostnameE(appSupport, stateDir)
	if err != nil {
		t.Fatalf("seed StableHostnameE: %v", err)
	}

	// Change install_id and make existing hostname file unreadable.
	if err := os.WriteFile(filepath.Join(appSupport, "config.json"), []byte(`{"install_id":"inst_changed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hostnamePath := filepath.Join(stateDir, "hostname")
	if err := os.Chmod(hostnamePath, 0o000); err != nil {
		t.Fatalf("chmod 0000: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(hostnamePath, 0o600)
	})

	if _, err := StableHostnameE(appSupport, stateDir); err == nil {
		t.Fatal("expected StableHostnameE error on unreadable hostname file")
	}
	// StableHostname wrapper must also preserve the existing unreadable file.
	_ = StableHostname(appSupport, stateDir)

	if err := os.Chmod(hostnamePath, 0o600); err != nil {
		t.Fatalf("restore chmod 0600: %v", err)
	}
	reloaded, err := StableHostnameE(appSupport, stateDir)
	if err != nil {
		t.Fatalf("reload after restoring permissions: %v", err)
	}
	if reloaded != original {
		t.Fatalf("persisted hostname was overwritten on read error: got %q want %q", reloaded, original)
	}
}
