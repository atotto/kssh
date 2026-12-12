package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// config is the content of the kssh config file.
type config struct {
	Key string
}

// defaultConfigPath returns $XDG_CONFIG_HOME/kssh/config on Linux, or "" when
// there is no config directory.
func defaultConfigPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "kssh", "config")
}

// readConfig reads the config file at path. A missing file is an empty config.
//
// Each line is a name and a value separated by spaces or tabs.
// Empty lines and lines starting with # are ignored.
func readConfig(path string) (config, error) {
	var c config
	if path == "" {
		return c, nil
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer f.Close()

	seen := map[string]bool{}
	s := bufio.NewScanner(f)
	for n := 1; s.Scan(); n++ {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value := line, ""
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			name, value = line[:i], line[i+1:]
		}
		name = strings.ToLower(name)
		value = strings.TrimSpace(value)
		if name != "key" {
			return c, fmt.Errorf("%s:%d: unknown option %q", path, n, name)
		}
		if value == "" {
			return c, fmt.Errorf("%s:%d: %s has no value", path, n, name)
		}
		if seen[name] {
			return c, fmt.Errorf("%s:%d: %s is set twice", path, n, name)
		}
		seen[name] = true

		c.Key, err = expandHome(value)
		if err != nil {
			return c, err
		}
	}
	return c, s.Err()
}

// expandHome replaces a leading ~/ with the home directory.
func expandHome(path string) (string, error) {
	rest, ok := strings.CutPrefix(path, "~/")
	if !ok {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, rest), nil
}

// keyPath chooses the key from -i, then KSSH_KEY_PATH, then the config file.
func keyPath(flagKey, envKey string, c config) string {
	for _, k := range []string{flagKey, envKey, c.Key} {
		if k != "" {
			return k
		}
	}
	return ""
}
