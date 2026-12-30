package exitplan

import (
	"fmt"
	"regexp"
	"strings"
)

// HostIfacePattern matches the interface name validation in
// scripts/hydrat-exit-router.sh (also Linux IFNAMSIZ limit of 15 chars).
var HostIfacePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// ValidKind reports whether kind is one of the host script enum values.
func ValidKind(kind string) bool {
	switch kind {
	case KindWireGuard, KindAmneziaWG, KindTun, KindUnknown:
		return true
	default:
		return false
	}
}

// ValidHostIface reports whether iface is a safe Linux interface name.
func ValidHostIface(iface string) bool {
	return HostIfacePattern.MatchString(iface)
}

// ValidExitID reports whether id is in 1..999.
func ValidExitID(id int) bool {
	return id >= MinExitID && id <= MaxExitID
}

// ValidateExitSpec validates a single plan entry using the same rules as the
// host script: id range, non-empty name, kind enum, safe interface name,
// boolean enabled and positive nullable handshake timeout.
func ValidateExitSpec(spec ExitSpec) error {
	if !ValidExitID(spec.ID) {
		return fmt.Errorf("exit id %d out of range %d..%d", spec.ID, MinExitID, MaxExitID)
	}
	if strings.TrimSpace(spec.Name) == "" {
		return fmt.Errorf("exit %d name must not be empty", spec.ID)
	}
	if !ValidKind(spec.Kind) {
		return fmt.Errorf("exit %d has unsupported kind %q", spec.ID, spec.Kind)
	}
	if !ValidHostIface(spec.HostIface) {
		return fmt.Errorf("exit %d has invalid host_iface %q", spec.ID, spec.HostIface)
	}
	if spec.HandshakeTimeoutSec != nil && *spec.HandshakeTimeoutSec <= 0 {
		return fmt.Errorf("exit %d handshake_timeout_sec must be positive", spec.ID)
	}
	return nil
}

// ValidatePlan validates the complete plan.json payload.
func ValidatePlan(plan Plan) error {
	if plan.Generation < 0 {
		return fmt.Errorf("plan generation %d must be non-negative", plan.Generation)
	}
	seen := make(map[int]struct{}, len(plan.Exits))
	for _, spec := range plan.Exits {
		if err := ValidateExitSpec(spec); err != nil {
			return err
		}
		if _, duplicate := seen[spec.ID]; duplicate {
			return fmt.Errorf("plan contains duplicate exit id %d", spec.ID)
		}
		seen[spec.ID] = struct{}{}
	}
	return nil
}

// ValidateStatusReport validates fields emitted by status.json. It explicitly
// accepts operstate "unknown" with carrier 1 for point-to-point interfaces.
func ValidateStatusReport(report StatusReport) error {
	if report.Generation < 0 {
		return fmt.Errorf("status generation %d must be non-negative", report.Generation)
	}
	seen := make(map[int]struct{}, len(report.Exits))
	for _, exit := range report.Exits {
		if !ValidExitID(exit.ID) {
			return fmt.Errorf("status exit id %d out of range", exit.ID)
		}
		if _, duplicate := seen[exit.ID]; duplicate {
			return fmt.Errorf("status contains duplicate exit id %d", exit.ID)
		}
		seen[exit.ID] = struct{}{}
		if strings.TrimSpace(exit.Name) == "" {
			return fmt.Errorf("status exit %d name must not be empty", exit.ID)
		}
		if !ValidKind(exit.Kind) {
			return fmt.Errorf("status exit %d has unsupported kind %q", exit.ID, exit.Kind)
		}
		if !ValidHostIface(exit.HostIface) {
			return fmt.Errorf("status exit %d has invalid host_iface %q", exit.ID, exit.HostIface)
		}
		if strings.TrimSpace(exit.OperState) == "" {
			return fmt.Errorf("status exit %d operstate must not be empty", exit.ID)
		}
		if exit.Carrier != 0 && exit.Carrier != 1 {
			return fmt.Errorf("status exit %d carrier %d must be 0 or 1", exit.ID, exit.Carrier)
		}
		if exit.LastHandshakeAgeSec != nil && *exit.LastHandshakeAgeSec < 0 {
			return fmt.Errorf("status exit %d last_handshake_age_sec must be non-negative", exit.ID)
		}
		if exit.HandshakeTimeoutSec != nil && *exit.HandshakeTimeoutSec <= 0 {
			return fmt.Errorf("status exit %d handshake_timeout_sec must be positive", exit.ID)
		}
	}
	return nil
}

// ValidateInventory validates inventory.json payload basics.
func ValidateInventory(inv Inventory) error {
	for i, iface := range inv.HostInterfaces {
		if strings.TrimSpace(iface) == "" {
			return fmt.Errorf("inventory host_interfaces[%d] must not be empty", i)
		}
	}
	return nil
}
