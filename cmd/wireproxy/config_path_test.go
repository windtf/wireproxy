package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestDefaultConfigPathsWithEmptyHome(t *testing.T) {
	if os.Getenv("WIREPROXY_TEST_EMPTY_HOME") == "1" {
		for _, path := range default_config_paths {
			if path == "/.config/wireproxy.conf" {
				t.Fatalf("unexpected default config path with empty HOME: %q", path)
			}
		}
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestDefaultConfigPathsWithEmptyHome$")
	cmd.Env = []string{"HOME=", "WIREPROXY_TEST_EMPTY_HOME=1"}
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(key, "HOME") || key == "WIREPROXY_TEST_EMPTY_HOME" {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("empty-HOME test failed: %v\n%s", err, out)
	}
}
