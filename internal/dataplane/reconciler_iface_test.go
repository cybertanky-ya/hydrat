package dataplane

import (
	"encoding/json"
	"testing"
)

func ifaceTestPlan() DesiredPlan {
	return DesiredPlan{
		Generation: 1,
		Outbounds: []Outbound{
			{ID: "exit-42", Protocol: ProtocolInterface, Config: json.RawMessage(
				`{"tag":"exit-42","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"},"streamSettings":{"sockopt":{"mark":12582954}}}`,
			)},
			{ID: "dns", Protocol: ProtocolDNS, Config: dnsTestConfig("exit-42")},
		},
		Clients: []ClientRoute{{
			ClientID: "alice", SourceCIDR: "10.44.0.2/32",
			TCPOutbound: "exit-42", UDPOutbound: "exit-42", DNSOutbound: "dns",
		}},
		DirectSuffixes: []string{".ru"}, FailClosed: true,
	}
}

// Interface exits serve both TCP and UDP client routes and may back DNS
// handlers like any other TCP-capable outbound.
func TestDesiredPlanAcceptsInterfaceOutbounds(t *testing.T) {
	plan := ifaceTestPlan()
	if err := plan.Validate(); err != nil {
		t.Fatalf("iface plan: %v", err)
	}
}

func TestDesiredPlanInterfaceReserveRules(t *testing.T) {
	tests := []struct {
		name   string
		change func(*DesiredPlan)
	}{
		{
			name: "Tor UDP outbound",
			change: func(plan *DesiredPlan) {
				plan.Outbounds = append(plan.Outbounds, Outbound{ID: "tor", Protocol: ProtocolTor})
				plan.Clients[0].UDPOutbound = "tor"
			},
		},
		{
			name: "Tor UDP reserve",
			change: func(plan *DesiredPlan) {
				plan.Outbounds = append(plan.Outbounds,
					Outbound{ID: "tor", Protocol: ProtocolTor},
					Outbound{ID: "vless", Protocol: ProtocolVLESS},
				)
				plan.Clients[0].TCPOutbound = "vless"
				plan.Clients[0].UDPOutbound = "vless"
				plan.Clients[0].TCPReserveOutbound = "exit-42"
				plan.Clients[0].UDPReserveOutbound = "tor"
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan := ifaceTestPlan()
			test.change(&plan)
			if err := plan.Validate(); err == nil {
				t.Fatal("invalid plan accepted")
			}
		})
	}
}

// An iface TCP reserve is valid, and a DNS handler may follow an iface TCP
// route (covered by the happy path above through dnsTestConfig).
func TestBuildDNSOutboundAcceptsInterfaceTarget(t *testing.T) {
	target := Outbound{ID: "exit-42", Protocol: ProtocolInterface, Config: json.RawMessage(
		`{"tag":"exit-42","protocol":"freedom"}`,
	)}
	outbound, err := BuildDNSOutbound("alice", target, "1.1.1.1")
	if err != nil {
		t.Fatalf("BuildDNSOutbound: %v", err)
	}
	if outbound.Protocol != ProtocolDNS {
		t.Fatalf("protocol = %q", outbound.Protocol)
	}
}
