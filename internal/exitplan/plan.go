package exitplan

import (
	"errors"
	"fmt"
)

const (
	// MarkBase and MarkMask define the fwmark family shared by the agent
	// policy rule (fwmark MarkBase/MarkMask -> AgentTable) and per-exit host
	// rules (fwmark MarkBase|id / HostMarkMask -> HostTableBase+id).
	MarkBase = 0x48590000
	MarkMask = 0xFFFF0000
	// HostMarkMask matches the low exit id bits too: every host exit needs its
	// own exact fwmark, otherwise all exits would match the first host rule.
	HostMarkMask = 0xFFFFFFFF

	MinExitID = 1
	MaxExitID = 999

	AgentTable       = 4400
	HostTableBase    = 4400
	HostRulePrioBase = 4400
	AgentRulePrio    = 9999

	DefaultHandshakeTimeoutSec = 180
	DefaultWeight              = 100

	KindWireGuard = "wireguard"
	KindAmneziaWG = "amneziawg"
	KindTun       = "tun"
	KindUnknown   = "unknown"
)

// HostTableMin and HostTableMax bound the host routing tables managed by
// scripts/hydrat-exit-router.sh (4400+id for id 1..999).
const (
	HostTableMin = HostTableBase + MinExitID
	HostTableMax = HostTableBase + MaxExitID
)

// ExitSpec is one entry of plan.json. Field names and JSON shape must match
// scripts/hydrat-exit-router.sh (validate_plan) exactly.
type ExitSpec struct {
	ID                  int    `json:"id"`
	Name                string `json:"name"`
	Kind                string `json:"kind"`
	HostIface           string `json:"host_iface"`
	Enabled             bool   `json:"enabled"`
	HandshakeTimeoutSec *int   `json:"handshake_timeout_sec"`
}

// Plan is the controller-written plan.json consumed by the host script.
type Plan struct {
	Generation int        `json:"generation"`
	Exits      []ExitSpec `json:"exits"`
}

// MarkForID returns the per-exit fwmark (MarkBase | exitID).
func MarkForID(id int) (int, error) {
	if id < MinExitID || id > MaxExitID {
		return 0, fmt.Errorf("exit id %d out of range %d..%d", id, MinExitID, MaxExitID)
	}
	return MarkBase | id, nil
}

// TableForID returns the host routing table id (HostTableBase + exitID).
func TableForID(id int) (int, error) {
	if id < MinExitID || id > MaxExitID {
		return 0, fmt.Errorf("exit id %d out of range %d..%d", id, MinExitID, MaxExitID)
	}
	return HostTableBase + id, nil
}

// HostRulePriorityForID returns the host ip-rule priority (HostRulePrioBase+exitID).
func HostRulePriorityForID(id int) (int, error) {
	if id < MinExitID || id > MaxExitID {
		return 0, fmt.Errorf("exit id %d out of range %d..%d", id, MinExitID, MaxExitID)
	}
	return HostRulePrioBase + id, nil
}

// AllocateExitID returns the lowest free exit id in 1..999 given the already
// used ids. It never returns an id already present in used.
func AllocateExitID(used []int) (int, error) {
	occupied := make(map[int]struct{}, len(used))
	for _, id := range used {
		if id >= MinExitID && id <= MaxExitID {
			occupied[id] = struct{}{}
		}
	}
	for id := MinExitID; id <= MaxExitID; id++ {
		if _, exists := occupied[id]; !exists {
			return id, nil
		}
	}
	return 0, errors.New("all exit ids 1..999 are allocated")
}
