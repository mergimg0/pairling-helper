package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestBusSecretCacheReloadsImmediatelyOnCreateAndReplace(t *testing.T) {
	home := t.TempDir()
	compDir := filepath.Join(home, ".claude", "companion")
	if err := os.MkdirAll(compDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	tokPath := filepath.Join(compDir, "connectd-bus-token")
	cache := &busSecretCache{home: home}

	// Before file exists, load creates a valid 0600 secret immediately.
	created := cache.load()
	if len(created) < 32 {
		t.Fatalf("expected auto-created bus secret, got %q", created)
	}
	if got := cache.load(); got != created {
		t.Fatalf("expected cached bus secret %q, got %q", created, got)
	}

	tok1 := strings.Repeat("a", 64)
	tmp1 := tokPath + ".tmp1"
	if err := os.WriteFile(tmp1, []byte(tok1+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile tmp1: %v", err)
	}
	if err := os.Rename(tmp1, tokPath); err != nil {
		t.Fatalf("Rename tmp1: %v", err)
	}
	if got := cache.load(); got != tok1 {
		t.Fatalf("expected immediate reload of tok1, got %q", got)
	}

	// Atomic replacement changes inode/mtime and must invalidate immediately.
	tok2 := strings.Repeat("b", 64)
	tmpPath := tokPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(tok2+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile tmp: %v", err)
	}
	if err := os.Rename(tmpPath, tokPath); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if got := cache.load(); got != tok2 {
		t.Fatalf("expected immediate reload of tok2 after rename, got %q", got)
	}
}

func TestPtyBrokerSecretCacheReloadsImmediatelyOnCreateAndReplace(t *testing.T) {
	home := t.TempDir()
	compDir := filepath.Join(home, ".claude", "companion")
	if err := os.MkdirAll(compDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	tokPath := filepath.Join(compDir, "pty-broker-token")
	cache := &ptyBrokerSecretCache{home: home}

	if got := cache.load(); got != "" {
		t.Fatalf("expected empty broker token before creation, got %q", got)
	}

	tok1 := strings.Repeat("c", 64)
	if err := os.WriteFile(tokPath, []byte(tok1+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile tok1: %v", err)
	}
	if got := cache.load(); got != tok1 {
		t.Fatalf("expected immediate reload of broker tok1, got %q", got)
	}

	tok2 := strings.Repeat("d", 64)
	tmpPath := tokPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(tok2+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile tmp: %v", err)
	}
	if err := os.Rename(tmpPath, tokPath); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if got := cache.load(); got != tok2 {
		t.Fatalf("expected immediate reload of broker tok2 after rename, got %q", got)
	}

	// Weakening permissions in-place (chmod 0644) must invalidate immediately!
	if err := os.Chmod(tokPath, 0o644); err != nil {
		t.Fatalf("Chmod 0644: %v", err)
	}
	if got := cache.load(); got != "" {
		t.Fatalf("expected empty token after chmod 0644, got %q", got)
	}
}

func TestBusSecretCacheRejectsInPlaceChmod(t *testing.T) {
	home := t.TempDir()
	compDir := filepath.Join(home, ".claude", "companion")
	if err := os.MkdirAll(compDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	tokPath := filepath.Join(compDir, "connectd-bus-token")
	tok := strings.Repeat("e", 64)
	if err := os.WriteFile(tokPath, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cache := &busSecretCache{home: home}
	if got := cache.load(); got != tok {
		t.Fatalf("expected initial bus token, got %q", got)
	}
	if err := os.Chmod(tokPath, 0o644); err != nil {
		t.Fatalf("Chmod 0644: %v", err)
	}
	if got := cache.load(); got != "" {
		t.Fatalf("expected empty bus token after chmod 0644, got %q", got)
	}
	if err := os.Chmod(tokPath, 0o600); err != nil {
		t.Fatalf("Chmod 0600: %v", err)
	}
	if got := cache.load(); got != tok {
		t.Fatalf("expected bus token to recover after chmod 0600, got %q", got)
	}
}

func TestLoadOrCreateBusSecretSelfHealsEmptyAndCorruptFilesAndSurvivesConcurrentBoot(t *testing.T) {
	// 1. 0-byte 0600 file (e.g. crash/ENOSPC artifact) self-heals atomically.
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "connectd-bus-token")
	t.Setenv("PAIRLING_BUS_TOKEN_FILE", tokPath)

	if err := os.WriteFile(tokPath, nil, 0o600); err != nil {
		t.Fatalf("WriteFile empty: %v", err)
	}
	healed := loadOrCreateBusSecret(dir)
	if len(healed) != 64 {
		t.Fatalf("expected 64-hex self-healed bus secret from 0-byte file, got %q", healed)
	}
	if again := loadOrCreateBusSecret(dir); again != healed {
		t.Fatalf("second load returned %q, want %q", again, healed)
	}
	info, err := os.Lstat(tokPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("healed file stat err=%v mode=%o", err, info.Mode().Perm())
	}

	// 2. Partial/corrupt 0600 file also self-heals atomically.
	if err := os.WriteFile(tokPath, []byte("not-hex-truncated\n"), 0o600); err != nil {
		t.Fatalf("WriteFile corrupt: %v", err)
	}
	healed2 := loadOrCreateBusSecret(dir)
	if len(healed2) != 64 {
		t.Fatalf("expected 64-hex self-healed bus secret from corrupt file, got %q", healed2)
	}

	// 3. Symlink at target path MUST fail closed without overwriting target.
	symDir := t.TempDir()
	targetFile := filepath.Join(symDir, "victim")
	if err := os.WriteFile(targetFile, []byte("keep-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(symDir, "connectd-bus-token")
	if err := os.Symlink(targetFile, symPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PAIRLING_BUS_TOKEN_FILE", symPath)
	if got := loadOrCreateBusSecret(symDir); got != "" {
		t.Fatalf("symlink bus token path must fail closed, got %q", got)
	}
	rawVictim, _ := os.ReadFile(targetFile)
	if string(rawVictim) != "keep-me\n" {
		t.Fatalf("symlink victim was modified: %q", string(rawVictim))
	}

	// 4. Concurrent cold-boot race across 16 goroutines must converge on the EXACT same 64-hex token.
	raceDir := t.TempDir()
	racePath := filepath.Join(raceDir, "connectd-bus-token")
	t.Setenv("PAIRLING_BUS_TOKEN_FILE", racePath)
	const workers = 16
	results := make([]string, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx] = loadOrCreateBusSecret(raceDir)
		}(i)
	}
	close(start)
	wg.Wait()
	want := results[0]
	if len(want) != 64 {
		t.Fatalf("concurrent cold boot produced invalid token %q", want)
	}
	for i, got := range results {
		if got != want {
			t.Fatalf("worker %d got %q, want %q (cold-boot race divergence)", i, got, want)
		}
	}
}
