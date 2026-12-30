package scheduler

import (
	"testing"
	"time"
)

func TestCanServeUDPMatchesUDPPoolRule(t *testing.T) {
	for _, testCase := range []struct {
		name      string
		candidate Candidate
		want      bool
	}{
		{"vless qualified", Candidate{Protocol: ProtocolVLESS, UDPQualified: true}, true},
		{"vless unqualified", Candidate{Protocol: ProtocolVLESS}, false},
		{"iface qualified", Candidate{Protocol: ProtocolInterface, UDPQualified: true}, true},
		{"iface unqualified", Candidate{Protocol: ProtocolInterface}, false},
		{"tor never serves udp", Candidate{Protocol: ProtocolTor, UDPQualified: true}, false},
	} {
		if got := CanServeUDP(testCase.candidate); got != testCase.want {
			t.Fatalf("%s: CanServeUDP = %t, want %t", testCase.name, got, testCase.want)
		}
	}
}

func ifaceTestCandidate(id, domain string, score float64, tcp, udp bool) Candidate {
	return Candidate{
		ID: id, Protocol: ProtocolInterface, Score: score,
		FailureDomain: domain,
		TCPQualified:  tcp, UDPQualified: udp,
		ReserveEligible: tcp,
		ActiveEligible:  tcp, ActiveFresh: tcp,
	}
}

func vlessTestCandidate(id, domain string, score float64, tcp, udp bool) Candidate {
	return Candidate{
		ID: id, Protocol: ProtocolVLESS, Score: score,
		FailureDomain: domain,
		TCPQualified:  tcp, UDPQualified: udp,
		ReserveEligible: tcp,
		ActiveEligible:  tcp, ActiveFresh: tcp,
	}
}

// Interface exits join the UDP pool only after successful UDP qualification:
// a TCP-only iface route can never receive a UDP assignment. When a dual
// iface exit exists, the UDP-first alignment also consolidates TCP onto it
// (the historical VLESS behaviour).
func TestSchedulerIfaceUDPRequiresQualification(t *testing.T) {
	now := time.Unix(1000, 0)
	scheduler := New(Policy{RoutingPrefer: RoutingPreferInterface})
	candidates := []Candidate{
		ifaceTestCandidate("iface-tcp", "ep-a", 100, true, false),
		ifaceTestCandidate("iface-dual", "ep-b", 90, true, true),
	}
	clients := []Client{{ID: "c1", LastTraffic: now}}
	result := scheduler.Schedule(now, clients, candidates)
	assignment, ok := result.Assignments["c1"]
	if !ok {
		t.Fatal("assignment missing")
	}
	if assignment.UDP == "iface-tcp" {
		t.Fatalf("TCP-only iface exit received UDP: %+v", assignment)
	}
	if assignment.UDP != "iface-dual" {
		t.Fatalf("UDP = %q, want iface-dual", assignment.UDP)
	}
	if assignment.TCP != "iface-dual" {
		t.Fatalf("TCP = %q, want iface-dual (UDP consolidation)", assignment.TCP)
	}
}

// A sole TCP-only iface exit serves TCP and leaves UDP blocked.
func TestSchedulerIfaceTCPOnlyLeavesUDPBlocked(t *testing.T) {
	now := time.Unix(1000, 0)
	scheduler := New(Policy{RoutingPrefer: RoutingPreferInterface})
	candidates := []Candidate{
		ifaceTestCandidate("iface-tcp", "ep-a", 100, true, false),
	}
	result := scheduler.Schedule(now, []Client{{ID: "c1", LastTraffic: now}}, candidates)
	assignment := result.Assignments["c1"]
	if assignment.TCP != "iface-tcp" {
		t.Fatalf("TCP = %q, want iface-tcp", assignment.TCP)
	}
	if assignment.UDP != "" {
		t.Fatalf("UDP = %q, want blocked", assignment.UDP)
	}
}

// A dual-qualified iface primary also serves its own UDP route.
func TestSchedulerIfaceDualServesUDP(t *testing.T) {
	now := time.Unix(1000, 0)
	scheduler := New(Policy{RoutingPrefer: RoutingPreferInterface})
	candidates := []Candidate{
		ifaceTestCandidate("iface-dual", "ep-b", 100, true, true),
	}
	clients := []Client{{ID: "c1", LastTraffic: now}}
	result := scheduler.Schedule(now, clients, candidates)
	assignment := result.Assignments["c1"]
	if assignment.TCP != "iface-dual" || assignment.UDP != "iface-dual" {
		t.Fatalf("assignment = %+v, want iface-dual for both", assignment)
	}
}

// Reserve selection must spread across failure domains: two iface exits
// behind one endpoint cannot serve as primary+reserve for the same client.
func TestSchedulerIfaceReservesSpreadFailureDomains(t *testing.T) {
	now := time.Unix(1000, 0)
	scheduler := New(Policy{RoutingPrefer: RoutingPreferInterface})
	primary := ifaceTestCandidate("iface-a", "ep-a", 100, true, true)
	sameDomain := ifaceTestCandidate("iface-b", "ep-a", 95, true, true)
	differentDomain := ifaceTestCandidate("iface-c", "ep-c", 90, true, true)
	candidates := []Candidate{primary, sameDomain, differentDomain}
	reserve, err := scheduler.SelectProspectiveReservesContext(
		t.Context(), now, "c1",
		Assignment{TCP: "iface-a", UDP: "iface-a"},
		candidates, ReserveSelection{},
	)
	if err != nil {
		t.Fatalf("SelectProspectiveReservesContext: %v", err)
	}
	if reserve.TCP != "iface-c" {
		t.Fatalf("TCP reserve = %q, want iface-c (distinct domain)", reserve.TCP)
	}
	if reserve.UDP != "iface-c" {
		t.Fatalf("UDP reserve = %q, want iface-c (distinct domain)", reserve.UDP)
	}
}

func TestSchedulerRoutingPreferModes(t *testing.T) {
	now := time.Unix(1000, 0)
	candidates := []Candidate{
		vlessTestCandidate("vless-a", "ep-v", 100, true, true),
		ifaceTestCandidate("iface-b", "ep-i", 100, true, true),
	}
	clients := []Client{{ID: "c1", LastTraffic: now}}

	tests := []struct {
		name   string
		prefer string
		want   string
	}{
		{name: "default prefers vless", prefer: "", want: "vless-a"},
		{name: "explicit vless", prefer: RoutingPreferVLESS, want: "vless-a"},
		{name: "iface preference", prefer: RoutingPreferInterface, want: "iface-b"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scheduler := New(Policy{RoutingPrefer: test.prefer})
			result := scheduler.Schedule(now, clients, candidates)
			if got := result.Assignments["c1"].TCP; got != test.want {
				t.Fatalf("TCP = %q, want %q", got, test.want)
			}
		})
	}

	t.Run("balanced mixes protocols deterministically", func(t *testing.T) {
		balanced := New(Policy{RoutingPrefer: RoutingPreferBalanced})
		first := balanced.Schedule(now, clients, candidates).Assignments["c1"].TCP
		if first != "vless-a" && first != "iface-b" {
			t.Fatalf("balanced chose %q", first)
		}
		second := New(Policy{RoutingPrefer: RoutingPreferBalanced}).
			Schedule(now, clients, candidates).Assignments["c1"].TCP
		if first != second {
			t.Fatalf("balanced selection is not deterministic: %q vs %q", first, second)
		}
	})
}

// Unknown routing preference values fall back to the historical VLESS default.
func TestSchedulerRoutingPreferUnknownFallsBack(t *testing.T) {
	now := time.Unix(1000, 0)
	scheduler := New(Policy{RoutingPrefer: "nonsense"})
	if scheduler.policy.RoutingPrefer != RoutingPreferVLESS {
		t.Fatalf("RoutingPrefer = %q, want %q", scheduler.policy.RoutingPrefer, RoutingPreferVLESS)
	}
	candidates := []Candidate{
		vlessTestCandidate("vless-a", "ep-v", 100, true, true),
		ifaceTestCandidate("iface-b", "ep-i", 100, true, true),
	}
	result := scheduler.Schedule(now, []Client{{ID: "c1", LastTraffic: now}}, candidates)
	if got := result.Assignments["c1"].TCP; got != "vless-a" {
		t.Fatalf("TCP = %q, want vless-a", got)
	}
}

// Emergency replacement must respect the UDP qualification of iface exits too.
func TestSchedulerIfaceEmergencyUDPQualifiedOnly(t *testing.T) {
	now := time.Unix(1000, 0)
	scheduler := New(Policy{RoutingPrefer: RoutingPreferInterface})
	failed := ifaceTestCandidate("iface-failed", "ep-a", 100, true, true)
	tcpOnly := ifaceTestCandidate("iface-tcp", "ep-b", 90, true, false)
	dual := ifaceTestCandidate("iface-dual", "ep-c", 80, true, true)
	candidates := []Candidate{failed, tcpOnly, dual}
	selected := scheduler.SelectEmergency(
		now, "c1", "udp", "iface-failed", candidates,
		map[string]int{}, map[string]int{},
	)
	if selected == "iface-tcp" {
		t.Fatal("emergency UDP replacement chose a TCP-only iface exit")
	}
	if selected != "iface-dual" {
		t.Fatalf("emergency UDP = %q, want iface-dual", selected)
	}
}
