package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadConfigReadsKey(t *testing.T) {
	path := writeConfig(t, `
# Cloud KMS key for kssh
Key	projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1
`)

	c, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"; c.Key != want {
		t.Errorf("key = %q, want %q", c.Key, want)
	}
}

func TestReadConfigExpandsHomeInKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	c, err := readConfig(writeConfig(t, "key ~/keys/client.pem\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, "keys", "client.pem"); c.Key != want {
		t.Errorf("key = %q, want %q", c.Key, want)
	}
}

func TestReadConfigWithoutFileIsEmpty(t *testing.T) {
	c, err := readConfig(filepath.Join(t.TempDir(), "config"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Key != "" {
		t.Errorf("key = %q, want none", c.Key)
	}
}

func TestReadConfigRefusesMistakes(t *testing.T) {
	for _, tt := range []struct {
		name, content, want string
	}{
		{"unknown option", "key projects/x\nkye projects/y\n", `:2: unknown option "kye"`},
		{"no value", "key\n", ":1: key has no value"},
		{"unknown option without value", "kye\n", `:1: unknown option "kye"`},
		{"set twice", "key projects/x\nkey projects/y\n", ":2: key is set twice"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readConfig(writeConfig(t, tt.content))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want one with %q", err, tt.want)
			}
		})
	}
}

func TestKeyPathPrefersFlagThenEnvThenConfig(t *testing.T) {
	c := config{Key: "from-config"}
	for _, tt := range []struct {
		flag, env string
		c         config
		want      string
	}{
		{"from-flag", "from-env", c, "from-flag"},
		{"", "from-env", c, "from-env"},
		{"", "", c, "from-config"},
		{"", "", config{}, ""},
	} {
		if got := keyPath(tt.flag, tt.env, tt.c); got != tt.want {
			t.Errorf("keyPath(%q, %q, %+v) = %q, want %q", tt.flag, tt.env, tt.c, got, tt.want)
		}
	}
}
