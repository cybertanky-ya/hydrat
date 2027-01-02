package gateway

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cybertanky-ya/hydrat/internal/agentapi"
)

const defaultSysClassNet = "/sys/class/net"

// ExitLinkMonitor observes the container-side veth of the Hydrat exit link
// (veth-hy-c) inside the agent network namespace. Probes through interface
// exits must fail closed while the link is missing or has no carrier.
type ExitLinkMonitor struct {
	Name string
	// Root is the sysfs class/net directory. Zero defaults to /sys/class/net.
	Root string
}

func NewExitLinkMonitor(name string) *ExitLinkMonitor {
	if name == "" {
		name = "veth-hy-c"
	}
	return &ExitLinkMonitor{Name: name}
}

func (monitor *ExitLinkMonitor) root() string {
	if monitor.Root == "" {
		return defaultSysClassNet
	}
	return monitor.Root
}

// State reads the current link state from sysfs. A missing interface is
// reported as Exists=false; no error is returned because the monitor is used
// on a fail-closed probe path.
func (monitor *ExitLinkMonitor) State() agentapi.ExitLinkStatus {
	status := agentapi.ExitLinkStatus{Interface: monitor.Name}
	base := filepath.Join(monitor.root(), monitor.Name)
	info, err := os.Stat(base)
	if err != nil || !info.IsDir() {
		return status
	}
	status.Exists = true
	if data, err := os.ReadFile(filepath.Join(base, "operstate")); err == nil {
		// A veth is not point-to-point: its operstate tracks the peer link.
		status.Up = strings.TrimSpace(string(data)) == "up"
	}
	if data, err := os.ReadFile(filepath.Join(base, "carrier")); err == nil {
		if value, convErr := strconv.Atoi(strings.TrimSpace(string(data))); convErr == nil {
			status.Carrier = value
		}
	}
	return status
}

// Ready reports whether interface traffic may leave through the veth pair.
func (monitor *ExitLinkMonitor) Ready() bool {
	status := monitor.State()
	return status.Exists && status.Up && status.Carrier == 1
}

// ExitLink implements agentapi.ExitLinkProvider for the health endpoint.
func (monitor *ExitLinkMonitor) ExitLink() agentapi.ExitLinkStatus {
	return monitor.State()
}

// ExitLinkChecker is the narrow interface the prober uses to fail closed.
type ExitLinkChecker interface {
	Ready() bool
}
