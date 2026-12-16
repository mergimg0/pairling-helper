package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

func DefaultAppSupportRoot(home string) string {
	if v := os.Getenv("PAIRLING_APP_SUPPORT_ROOT"); v != "" {
		return v
	}
	if v := os.Getenv("COMPANION_APP_SUPPORT_ROOT"); v != "" {
		return v
	}
	if home == "" {
		if detected, err := os.UserHomeDir(); err == nil {
			home = detected
		}
	}
	return filepath.Join(home, "Library", "Application Support", "Pairling")
}

func DefaultStateDir(home string) string {
	return filepath.Join(DefaultAppSupportRoot(home), "connectd", "tsnet-state")
}

func LoadInstallID(appSupportRoot string) string {
	for _, candidate := range []string{
		filepath.Join(appSupportRoot, "config.json"),
		filepath.Join(appSupportRoot, "state", "install-id"),
	} {
		value := loadInstallIDCandidate(candidate)
		if value != "" {
			return value
		}
	}
	return ""
}

func HostnameFromInstallID(installID string) string {
	slug := sanitizeHostnamePart(installID)
	if slug == "" {
		slug = randomSlug()
	}
	if len(slug) > 11 {
		slug = strings.Trim(slug[:11], "-")
	}
	if slug == "" {
		slug = "mac"
	}
	return "pairling-" + slug
}

// StableHostname returns a tailnet hostname that survives a regenerated
// install_id. It persists the first computed hostname atomically under the
// state directory and reuses it thereafter, so a reinstall that only changes
// install_id does not change the *.ts.net name, which would otherwise reset
// the Funnel certificate. If persistence fails, the error is logged rather
// than silently discarded.
func StableHostname(appSupportRoot, stateDir string) string {
	name, err := StableHostnameE(appSupportRoot, stateDir)
	if err != nil {
		log.Printf("connectd: stable hostname persistence warning: %v", err)
		if name == "" {
			return HostnameFromInstallID(LoadInstallID(appSupportRoot))
		}
	}
	return name
}

// StableHostnameE loads or atomically persists the stable tailnet hostname
// under `<stateDir>/hostname` using CreateTemp (0600) + Sync + Close + Rename
// + parent directory Sync. Unreadable existing hostname files fail closed
// without overwriting.
func StableHostnameE(appSupportRoot, stateDir string) (string, error) {
	path := filepath.Join(stateDir, "hostname")
	data, err := os.ReadFile(path)
	if err == nil {
		if name := strings.TrimSpace(string(data)); name != "" {
			return name, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read stable hostname %s: %w", path, err)
	}

	name := HostnameFromInstallID(LoadInstallID(appSupportRoot))
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return name, fmt.Errorf("create stable hostname dir %s: %w", stateDir, err)
	}
	if err := writeFileAtomic0600(stateDir, path, ".hostname-*.tmp", []byte(name+"\n")); err != nil {
		return name, fmt.Errorf("persist stable hostname %s: %w", path, err)
	}
	return name, nil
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

func loadInstallIDCandidate(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if strings.HasSuffix(path, ".json") {
		var payload struct {
			InstallID string `json:"install_id"`
		}
		if json.Unmarshal(data, &payload) == nil {
			return strings.TrimSpace(payload.InstallID)
		}
		return ""
	}
	return strings.TrimSpace(string(data))
}

func sanitizeHostnamePart(value string) string {
	var b strings.Builder
	lastHyphen := false
	for _, r := range strings.ToLower(value) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastHyphen = false
			continue
		}
		if !lastHyphen {
			b.WriteByte('-')
			lastHyphen = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func randomSlug() string {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "mac"
	}
	return hex.EncodeToString(buf[:])
}
