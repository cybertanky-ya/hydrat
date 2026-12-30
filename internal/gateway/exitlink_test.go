package gateway

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func writeSysfsInterface(t *testing.T, root, name, operstate string, carrier int) {
	t.Helper()
	base := filepath.Join(root, name)
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "operstate"), []byte(operstate+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "carrier"), []byte(strconv.Itoa(carrier)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestExitLinkMonitorStates(t *testing.T) {
	root := t.TempDir()
	writeSysfsInterface(t, root, "veth-hy-c", "up", 1)
	writeSysfsInterface(t, root, "veth-down", "down", 0)
	writeSysfsInterface(t, root, "veth-nocarrier", "up", 0)

	tests := []struct {
		name        string
		iface       string
		wantExists  bool
		wantUp      bool
		wantCarrier int
		wantReady   bool
	}{
		{name: "missing interface", iface: "veth-gone", wantReady: false},
		{name: "healthy link", iface: "veth-hy-c", wantExists: true, wantUp: true, wantCarrier: 1, wantReady: true},
		{name: "peer down", iface: "veth-down", wantExists: true, wantUp: false, wantCarrier: 0},
		{name: "no carrier", iface: "veth-nocarrier", wantExists: true, wantUp: true, wantCarrier: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			monitor := &ExitLinkMonitor{Name: test.iface, Root: root}
			status := monitor.State()
			if status.Exists != test.wantExists {
				t.Fatalf("Exists = %t, want %t", status.Exists, test.wantExists)
			}
			if status.Up != test.wantUp {
				t.Fatalf("Up = %t, want %t", status.Up, test.wantUp)
			}
			if status.Carrier != test.wantCarrier {
				t.Fatalf("Carrier = %d, want %d", status.Carrier, test.wantCarrier)
			}
			if got := monitor.Ready(); got != test.wantReady {
				t.Fatalf("Ready = %t, want %t", got, test.wantReady)
			}
			if status.Interface != test.iface {
				t.Fatalf("Interface = %q", status.Interface)
			}
		})
	}
}

func TestExitLinkMonitorDefaults(t *testing.T) {
	monitor := NewExitLinkMonitor("")
	if monitor.Name != "veth-hy-c" {
		t.Fatalf("default name = %q", monitor.Name)
	}
	if monitor.root() != "/sys/class/net" {
		t.Fatalf("default root = %q", monitor.root())
	}
}
