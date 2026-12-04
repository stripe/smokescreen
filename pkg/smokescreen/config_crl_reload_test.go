package smokescreen

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func setupReloadableCrl(t *testing.T) (config *Config, crlPath string, good []byte) {
	t.Helper()
	pkiDir := filepath.Join("..", "..", "cmd", "testdata", "pki")

	good, err := os.ReadFile(filepath.Join(pkiDir, "crl.pem"))
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	crlPath = filepath.Join(t.TempDir(), "test.crl")
	if err := os.WriteFile(crlPath, good, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	config = NewConfig()
	if err := addCertsFromFile(config, x509.NewCertPool(), filepath.Join(pkiDir, "ca.pem")); err != nil {
		t.Fatalf("addCertsFromFile() error = %v", err)
	}
	if err := config.SetupCrls([]string{crlPath}); err != nil {
		t.Fatalf("SetupCrls() error = %v", err)
	}
	return config, crlPath, good
}

// writeWithMtime rewrites path and gives it a distinct mtime, so the change is
// seen even on filesystems with coarse timestamps.
func writeWithMtime(t *testing.T, path string, data []byte, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatalf("Chtimes() error = %v", err)
	}
}

func revokedMapID(config *Config) uintptr {
	config.crlMu.RLock()
	defer config.crlMu.RUnlock()
	return reflect.ValueOf(config.revokedCertSerials).Pointer()
}

func TestReloadCrlsIfChanged(t *testing.T) {
	config, path, good := setupReloadableCrl(t)
	loaded := revokedMapID(config)

	t.Run("unchanged file is not reloaded", func(t *testing.T) {
		config.reloadCrlsIfChanged()
		if got := revokedMapID(config); got != loaded {
			t.Fatal("CRLs were reloaded although the file did not change")
		}
	})

	t.Run("failed reload keeps the previous CRLs and retries", func(t *testing.T) {
		writeWithMtime(t, path, []byte("not a CRL"), time.Now().Add(time.Hour))
		config.reloadCrlsIfChanged()
		if got := revokedMapID(config); got != loaded {
			t.Fatal("a failed reload replaced the CRLs in use")
		}
		if len(config.revokedCertSerials) == 0 {
			t.Fatal("previous revoked serials were lost")
		}
	})

	t.Run("changed file is reloaded", func(t *testing.T) {
		writeWithMtime(t, path, good, time.Now().Add(2*time.Hour))
		config.reloadCrlsIfChanged()
		if got := revokedMapID(config); got == loaded {
			t.Fatal("CRLs were not reloaded after the file changed")
		}
		if len(config.revokedCertSerials) == 0 {
			t.Fatal("reloaded CRLs contain no revoked serials")
		}
	})
}

func TestStartCrlWatcher(t *testing.T) {
	t.Run("no CRL files starts nothing", func(t *testing.T) {
		config := NewConfig()
		stop := config.startCrlWatcher()
		stop()
	})

	t.Run("negative interval disables reloading", func(t *testing.T) {
		config, path, good := setupReloadableCrl(t)
		config.CrlReloadInterval = -1
		loaded := revokedMapID(config)
		defer config.startCrlWatcher()()

		writeWithMtime(t, path, good, time.Now().Add(time.Hour))
		time.Sleep(100 * time.Millisecond)
		if got := revokedMapID(config); got != loaded {
			t.Fatal("CRLs were reloaded although reloading is disabled")
		}
	})

	t.Run("reloads a changed file", func(t *testing.T) {
		config, path, good := setupReloadableCrl(t)
		config.CrlReloadInterval = 10 * time.Millisecond
		loaded := revokedMapID(config)
		defer config.startCrlWatcher()()

		writeWithMtime(t, path, good, time.Now().Add(time.Hour))
		deadline := time.Now().Add(5 * time.Second)
		for revokedMapID(config) == loaded {
			if time.Now().After(deadline) {
				t.Fatal("CRLs were not reloaded after the file changed")
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}
