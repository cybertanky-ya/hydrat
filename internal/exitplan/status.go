package exitplan

import "time"

// InterfaceStatus is one exit entry in status.json as written by
// scripts/hydrat-exit-router.sh. For wireguard/amneziawg the script also emits
// endpoint, last_handshake_age_sec and handshake_timeout_sec.
//
// OperState may be "unknown" for point-to-point interfaces (wg/awg/tun) even
// when the link is up (Carrier == 1); that is a valid observed state, not an
// error.
type InterfaceStatus struct {
	ID                  int    `json:"id"`
	Name                string `json:"name"`
	Kind                string `json:"kind"`
	HostIface           string `json:"host_iface"`
	Enabled             bool   `json:"enabled"`
	OperState           string `json:"operstate"`
	Carrier             int    `json:"carrier"`
	Endpoint            string `json:"endpoint,omitempty"`
	LastHandshakeAgeSec *int   `json:"last_handshake_age_sec,omitempty"`
	HandshakeTimeoutSec *int   `json:"handshake_timeout_sec,omitempty"`
}

// StatusReport mirrors status.json (generation, generated_at, exits[]).
type StatusReport struct {
	Generation  int               `json:"generation"`
	GeneratedAt time.Time         `json:"generated_at"`
	Exits       []InterfaceStatus `json:"exits"`
}

// Inventory mirrors inventory.json written by the host script.
type Inventory struct {
	GeneratedAt    time.Time `json:"generated_at"`
	HostInterfaces []string  `json:"host_interfaces"`
}
