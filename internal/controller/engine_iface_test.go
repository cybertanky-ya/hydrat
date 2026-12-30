package controller

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/only-hydrat/hydrat/internal/dataplane"
	"github.com/only-hydrat/hydrat/internal/exitplan"
	"github.com/only-hydrat/hydrat/internal/scheduler"
	"github.com/only-hydrat/hydrat/internal/secretbox"
	"github.com/only-hydrat/hydrat/internal/sources"
	"github.com/only-hydrat/hydrat/internal/store"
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
