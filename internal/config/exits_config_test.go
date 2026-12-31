package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExitsDefaultsValidate(t *testing.T) {
	cfg := Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
	if !cfg.Exits.Enabled || cfg.Exits.Dir != "/data/exits" ||
		cfg.Exits.MarkBase != 0x48590000 || cfg.Exits.MarkMask != 0xFFFF0000 ||
		cfg.Exits.TableBase != 4400 || cfg.Exits.AgentTable != 4400 ||
		cfg.Exits.VethHost != "veth-hy-h" || cfg.Exits.VethContainer != "veth-hy-c" ||
		cfg.Exits.VethHostIP != "169.254.77.1/24" || cfg.Exits.VethContainerIP != "169.254.77.2/24" ||
		cfg.Exits.DefaultHandshakeTimeoutSec != 180 ||
		cfg.Exits.StatusStaleThreshold != 5*time.Minute {
		t.Fatalf("unexpected exits defaults: %+v", cfg.Exits)
	}
}

func TestExitsLoadFromYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	body := "exits:\n" +
		"  enabled: true\n" +
		"  dir: /tmp/hydrat-exits\n" +
		"  mark_base: 0x48590000\n" +
		"  mark_mask: 0xFFFF0000\n" +
		"  table_base: 4400\n" +
		"  agent_table: 4400\n" +
		"  agent_rule_prio: 9999\n" +
		"  veth_host: veth-hy-h\n" +
		"  veth_container: veth-hy-c\n" +
		"  veth_host_ip: 169.254.77.1/30\n" +
		"  veth_container_ip: 169.254.77.2/30\n" +
		"  default_handshake_timeout_sec: 240\n" +
		"  status_stale_threshold: 2m\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Exits.Dir != "/tmp/hydrat-exits" ||
		cfg.Exits.DefaultHandshakeTimeoutSec != 240 ||
		cfg.Exits.StatusStaleThreshold != 2*time.Minute {
		t.Fatalf("loaded exits=%+v", cfg.Exits)
	}
}

func TestExitsValidationRejectsInvalidValues(t *testing.T) {
	tests := map[string]func(*ExitsConfig){
		"empty_dir":             func(c *ExitsConfig) { c.Dir = "" },
		"negative_mark_base":    func(c *ExitsConfig) { c.MarkBase = -1 },
		"zero_mask":             func(c *ExitsConfig) { c.MarkMask = 0 },
		"mask_low_bits":         func(c *ExitsConfig) { c.MarkMask = 0xFFFFFFFF },
		"base_outside_mask":     func(c *ExitsConfig) { c.MarkBase = 0x48590001 },
		"table_base_too_high":   func(c *ExitsConfig) { c.TableBase = 65535 },
		"agent_table_zero":      func(c *ExitsConfig) { c.AgentTable = 0 },
		"agent_prio_too_high":   func(c *ExitsConfig) { c.AgentRulePrio = 40000 },
		"bad_veth_host":         func(c *ExitsConfig) { c.VethHost = "bad iface" },
		"same_veth_names":       func(c *ExitsConfig) { c.VethContainer = c.VethHost },
		"bad_veth_host_ip":      func(c *ExitsConfig) { c.VethHostIP = "not-a-cidr" },
		"ipv6_veth_ip":          func(c *ExitsConfig) { c.VethHostIP = "fd00::1/64" },
		"same_veth_ip":          func(c *ExitsConfig) { c.VethContainerIP = c.VethHostIP },
		"zero_handshake":        func(c *ExitsConfig) { c.DefaultHandshakeTimeoutSec = 0 },
		"negative_stale_window": func(c *ExitsConfig) { c.StatusStaleThreshold = -time.Second },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := Defaults()
			mutate(&cfg.Exits)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "exits.") {
				t.Fatalf("error=%v, want exits.* validation error", err)
			}
		})
	}
}

func TestExitsDisabledSkipsValidation(t *testing.T) {
	cfg := Defaults()
	cfg.Exits.Enabled = false
	cfg.Exits.Dir = ""
	cfg.Exits.MarkMask = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled exits must skip validation: %v", err)
	}
}
