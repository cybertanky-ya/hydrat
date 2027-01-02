package controller

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/cybertanky-ya/hydrat/internal/dataplane"
	"github.com/cybertanky-ya/hydrat/internal/exitplan"
	"github.com/cybertanky-ya/hydrat/internal/scheduler"
	"github.com/cybertanky-ya/hydrat/internal/secretbox"
	"github.com/cybertanky-ya/hydrat/internal/sources"
	"github.com/cybertanky-ya/hydrat/internal/store"
)

type stubExitRouteProvider struct {
	routes []ExitRouteState
}

func (provider stubExitRouteProvider) ExitRoutes() []ExitRouteState {
	return provider.routes
}

func TestEngineOutboundRendersInterfaceExit(t *testing.T) {
	engine := &Engine{}
	candidates := map[string]store.Candidate{
		"exit-42": {ID: "exit-42", Kind: sources.KindInterface, Lifecycle: store.CandidateLifecycleActive},
	}
	payloads := map[string]string{"exit-42": "42"}
	outbounds := map[string]dataplane.Outbound{}
	id, err := engine.outbound("c1", "exit-42", candidates, payloads, nil, outbounds)
	if err != nil {
		t.Fatalf("outbound: %v", err)
	}
	if id != "exit-42" {
		t.Fatalf("outbound id = %q", id)
	}
	outbound, exists := outbounds["exit-42"]
	if !exists {
		t.Fatal("outbound was not rendered")
	}
	if outbound.Protocol != dataplane.ProtocolInterface {
		t.Fatalf("protocol = %q", outbound.Protocol)
	}
	var config struct {
		Tag            string `json:"tag"`
		Protocol       string `json:"protocol"`
		StreamSettings struct {
			SockOpt map[string]int `json:"sockopt"`
		} `json:"streamSettings"`
	}
	if err := json.Unmarshal(outbound.Config, &config); err != nil {
		t.Fatal(err)
	}
	if config.Tag != "exit-42" || config.Protocol != "freedom" {
		t.Fatalf("unexpected config: %+v", config)
	}
	if got := config.StreamSettings.SockOpt["mark"]; got != exitplan.MarkBase|42 {
		t.Fatalf("mark = %#x, want %#x", got, exitplan.MarkBase|42)
	}
	if _, forbidden := config.StreamSettings.SockOpt["interface"]; forbidden {
		t.Fatal("sockopt.interface is forbidden")
	}
	// Rendering twice must reuse the shared outbound.
	if _, err := engine.outbound("c2", "exit-42", candidates, payloads, nil, outbounds); err != nil {
		t.Fatalf("second outbound: %v", err)
	}
	if len(outbounds) != 1 {
		t.Fatalf("outbounds = %d, want 1 shared exit outbound", len(outbounds))
	}
}

func TestEngineOutboundRejectsInvalidExitPayload(t *testing.T) {
	engine := &Engine{}
	candidates := map[string]store.Candidate{
		"exit-42": {ID: "exit-42", Kind: sources.KindInterface},
	}
	for _, payload := range []string{"", "abc", "0", "1000"} {
		outbounds := map[string]dataplane.Outbound{}
		if _, err := engine.outbound(
			"c1", "exit-42", candidates, map[string]string{"exit-42": payload}, nil, outbounds,
		); err == nil {
			t.Fatalf("payload %q must be rejected", payload)
		}
	}
}

func TestEngineSnapshotInjectsExitCandidates(t *testing.T) {
	ctx := context.Background()
	box, _ := secretbox.New(make([]byte, secretbox.KeySize))
	database, err := store.Open(filepath.Join(t.TempDir(), "state.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Unix(1_800_000_000, 0)
	provider := stubExitRouteProvider{routes: []ExitRouteState{{
		ID: 42, Name: "wg-home", Kind: exitplan.KindWireGuard, HostIface: "wg0",
		Endpoint: "198.51.100.10:51820", UDPEnabled: true, Weight: 100,
		Qualified: true, UDPQualified: true, Score: 82, LatencyMS: 40,
		ThroughputMbps: 12, FailureDomain: "198.51.100.10:51820", UpdatedAt: now,
	}}}
	engine := NewEngine(
		database, &engineAgent{}, nil, scheduler.New(scheduler.PolicyDefaults()),
		[]byte("secret"), WithExitRoutes(provider),
	)
	snapshot, err := engine.routeCandidateSnapshot(
		ctx, now, nil, nil, nil, false,
	)
	if err != nil {
		t.Fatalf("routeCandidateSnapshot: %v", err)
	}
	candidate, exists := snapshot.allByID["exit-42"]
	if !exists {
		t.Fatal("exit candidate missing from snapshot")
	}
	if candidate.Protocol != scheduler.ProtocolInterface {
		t.Fatalf("protocol = %q", candidate.Protocol)
	}
	if !candidate.TCPQualified || !candidate.UDPQualified || !candidate.ReserveEligible {
		t.Fatalf("exit candidate qualification = %+v", candidate)
	}
	if candidate.FailureDomain != "198.51.100.10:51820" {
		t.Fatalf("failure domain = %q", candidate.FailureDomain)
	}
	if candidate.QoETracked {
		t.Fatal("interface exits must not be QoE-tracked")
	}
	row, exists := snapshot.rowsByID["exit-42"]
	if !exists || row.Kind != sources.KindInterface {
		t.Fatalf("row = %+v", row)
	}
	if payload := snapshot.payloadByCandidate["exit-42"]; payload != "42" {
		t.Fatalf("payload = %q", payload)
	}
	found := false
	for _, placement := range snapshot.placementCandidates {
		if placement.ID == "exit-42" {
			found = true
		}
	}
	if !found {
		t.Fatal("qualified exit must be placement-eligible")
	}
}

func TestHardPlanReserveMappingsSkipInterfaceExits(t *testing.T) {
	rowsByID := map[string]store.Candidate{
		"exit-42": {ID: "exit-42", Kind: sources.KindInterface},
		"cand-a":  {ID: "cand-a", Kind: sources.KindVLESS},
		"cand-b":  {ID: "cand-b", Kind: sources.KindVLESS},
	}
	// TCP pair has an interface-exit primary, UDP pair an interface-exit
	// reserve: neither may reach the store snapshot validation.
	plan := dataplane.DesiredPlan{Clients: []dataplane.ClientRoute{{
		ClientID:           "c1",
		TCPOutbound:        "exit-42",
		TCPReserveOutbound: "cand-a",
		UDPOutbound:        "cand-a",
		UDPReserveOutbound: "exit-42",
	}}}
	assignments := map[string]store.AssignmentRecord{
		"c1": {ClientID: "c1", TCPOutbound: "exit-42", UDPOutbound: "cand-a"},
	}
	if mappings := hardPlanReserveMappings(plan, assignments, rowsByID); len(mappings) != 0 {
		t.Fatalf("pairs referencing interface exits must not persist: %+v", mappings)
	}
	plan.Clients[0].TCPOutbound = "cand-a"
	plan.Clients[0].TCPReserveOutbound = "cand-b"
	plan.Clients[0].UDPOutbound = "cand-b"
	plan.Clients[0].UDPReserveOutbound = "cand-a"
	assignments["c1"] = store.AssignmentRecord{
		ClientID: "c1", TCPOutbound: "cand-a", UDPOutbound: "cand-b",
	}
	mappings := hardPlanReserveMappings(plan, assignments, rowsByID)
	if len(mappings) != 1 || mappings[0].TCPReserveCandidateID != "cand-b" ||
		mappings[0].UDPReserveCandidateID != "cand-a" {
		t.Fatalf("inventory-backed pairs must persist: %+v", mappings)
	}
}

// Readiness gates must not lag behind the scheduler: a UDP-qualified iface
// exit is a valid UDP primary/reserve just like VLESS.
func TestStaticCoverFeasibilityCountsInterfaceUDP(t *testing.T) {
	clients := []scheduler.Client{{ID: "alice"}}
	candidates := []scheduler.Candidate{
		{
			ID: "exit-1", Protocol: scheduler.ProtocolInterface,
			TCPQualified: true, UDPQualified: true, ReserveEligible: true,
			FailureDomain: "198.51.100.10:51820",
		},
		{
			ID: "vless-1", Protocol: scheduler.ProtocolVLESS, RouteKey: "route-vless-1",
			TCPQualified: true, UDPQualified: true, ReserveEligible: true,
			FailureDomain: "vless-1",
		},
	}
	if err := staticallyImpossibleCriticalCoverage(clients, candidates, 16, false); err != nil {
		t.Fatalf("iface+VLESS pool must be able to cover UDP: %v", err)
	}
	// A sole exit can never cover its own reserve: reserves must be distinct.
	if err := staticallyImpossibleCriticalCoverage(clients, candidates[:1], 16, false); err == nil {
		t.Fatal("sole exit must not cover primary+reserve alone")
	}
}

func TestEngineCapacityReadyAcceptsInterfaceUDPPrimary(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_900_000_000, 0)
	database, candidates := newEngineQoEFixture(t, now, []engineQoECandidateSpec{
		{name: "vless-a", kind: sources.KindVLESS, score: 50, tcp: true, udp: true, failureDomain: "vless-a"},
	})
	qualifyEngineReserveCandidates(t, database, now, candidates)
	putEngineQoEClient(t, database, "c1", "10.44.0.2/32", now, false, "", "")
	provider := stubExitRouteProvider{routes: []ExitRouteState{{
		ID: 42, Name: "wg-home", Kind: exitplan.KindWireGuard, HostIface: "wg0",
		Endpoint: "198.51.100.10:51820", UDPEnabled: true, Weight: 100,
		Qualified: true, UDPQualified: true, Score: 90, LatencyMS: 40,
		ThroughputMbps: 12, FailureDomain: "198.51.100.10:51820", UpdatedAt: now,
	}}}
	agent := &engineAgent{}
	engine := NewEngine(
		database, agent, nil,
		scheduler.New(scheduler.Policy{RoutingPrefer: scheduler.RoutingPreferInterface}),
		[]byte("secret"),
		WithQoEEnabled(false), WithActiveProbeInterval(time.Minute),
		WithActiveCriticalRouteLimit(16), WithExitRoutes(provider),
	)
	if err := engine.Cycle(ctx, now); err != nil {
		t.Fatal(err)
	}
	route := agent.plans[len(agent.plans)-1].Clients[0]
	if route.UDPOutbound != "exit-42" {
		t.Fatalf("UDP primary = %q, want the interface exit", route.UDPOutbound)
	}
	if err := engine.CapacityReady(ctx, now); err != nil {
		t.Fatalf("interface exit UDP primary must satisfy readiness: %v", err)
	}
}

func TestEngineSnapshotOmitsUnqualifiedExitFromPlacement(t *testing.T) {
	ctx := context.Background()
	box, _ := secretbox.New(make([]byte, secretbox.KeySize))
	database, err := store.Open(filepath.Join(t.TempDir(), "state.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Unix(1_800_000_000, 0)
	provider := stubExitRouteProvider{routes: []ExitRouteState{{
		ID: 43, Name: "awg-down", Kind: exitplan.KindAmneziaWG, HostIface: "awg0",
		Qualified: false, UDPQualified: false, FailureDomain: "iface:awg0",
		Reason: "carrier_down", UpdatedAt: now,
	}}}
	engine := NewEngine(
		database, &engineAgent{}, nil, scheduler.New(scheduler.PolicyDefaults()),
		[]byte("secret"), WithExitRoutes(provider),
	)
	snapshot, err := engine.routeCandidateSnapshot(
		ctx, now, nil, nil, nil, false,
	)
	if err != nil {
		t.Fatalf("routeCandidateSnapshot: %v", err)
	}
	for _, placement := range snapshot.placementCandidates {
		if placement.ID == "exit-43" {
			t.Fatal("unqualified exit must not be placement-eligible")
		}
	}
}
