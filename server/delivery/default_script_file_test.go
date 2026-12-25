package delivery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDefaultSieveScript(t *testing.T) {
	builtin, err := LoadDefaultSieveScript("")
	if err != nil {
		t.Fatalf("empty path: %v", err)
	}
	if builtin != DefaultSieveScript {
		t.Fatal("empty path did not return the built-in default script")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "default.sieve")
	const script = "require \"fileinto\";\nfileinto \"Archive\";\n"
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		t.Fatalf("write script: %v", err)
	}
	got, err := LoadDefaultSieveScript(path)
	if err != nil {
		t.Fatalf("load script: %v", err)
	}
	if got != script {
		t.Errorf("loaded script = %q, want %q", got, script)
	}

	if _, err := LoadDefaultSieveScript(filepath.Join(dir, "missing.sieve")); err == nil {
		t.Error("missing file returned no error")
	}

	if err := os.WriteFile(path, []byte("require \"fileinto\";\nfileinto \"A\x00B\";\n"), 0600); err != nil {
		t.Fatalf("write NUL script: %v", err)
	}
	if _, err := LoadDefaultSieveScript(path); err == nil || !strings.Contains(err.Error(), "NUL") {
		t.Errorf("NUL script error = %v, want NUL refusal", err)
	}
}
