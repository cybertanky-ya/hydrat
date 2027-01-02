package controller

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cybertanky-ya/hydrat/internal/agentapi"
	"github.com/cybertanky-ya/hydrat/internal/exitplan"
	"github.com/cybertanky-ya/hydrat/internal/health"
	"github.com/cybertanky-ya/hydrat/internal/sources"
	"github.com/cybertanky-ya/hydrat/internal/store"
)

func intPtr(value int) *int { return &value }

func healthEvaluation(tcp, udp bool, score float64) health.Evaluation {
	return health.Evaluation{Score: score, TCPQualified: tcp, UDPQualified: udp}
}

func healthMetrics() health.Metrics {
	return health.Metrics{Latency: 40 * time.Millisecond, ThroughputMbps: 12}
}

func writeStatus(t *testing.T, dir string, report exitplan.StatusReport) {
	t.Helper()
	payload, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "status.json"), payload, 0o644); err != nil {
		t.Fatalf("write status: %v", err)
	}
}

func TestEvaluateExitStatusVerdicts(t *testing.T) {
	tests := []struct {
		name       string
		status     exitplan.InterfaceStatus
		wantLinkOK bool
		wantHard   bool
		wantReason string
	}{
		{
			name: "tun up with carrier",
			status: exitplan.InterfaceStatus{
				ID: 1, Kind: exitplan.KindTun, HostIface: "tun0",
				Enabled: true, OperState: "unknown", Carrier: 1,
			},
			wantLinkOK: true,
		},
		{
			name: "tun down",
			status: exitplan.InterfaceStatus{
				ID: 1, Kind: exitplan.KindTun, HostIface: "tun0",
				Enabled: true, OperState: "down", Carrier: 1,
			},
			wantHard: true, wantReason: "link_down:down",
		},
		{
			name: "carrier lost",
			status: exitplan.InterfaceStatus{
				ID: 2, Kind: exitplan.KindWireGuard, HostIface: "wg0",
				Enabled: true, OperState: "up", Carrier: 0,
				LastHandshakeAgeSec: intPtr(10), HandshakeTimeoutSec: intPtr(180),
			},
			wantHard: true, wantReason: "carrier_down",
		},
		{
			name: "wireguard fresh handshake",
			status: exitplan.InterfaceStatus{
				ID: 3, Kind: exitplan.KindWireGuard, HostIface: "wg0",
				Enabled: true, OperState: "unknown", Carrier: 1,
				LastHandshakeAgeSec: intPtr(30), HandshakeTimeoutSec: intPtr(180),
			},
			wantLinkOK: true,
		},
		{
			name: "amneziawg handshake timeout",
			status: exitplan.InterfaceStatus{
				ID: 4, Kind: exitplan.KindAmneziaWG, HostIface: "awg0",
				Enabled: true, OperState: "up", Carrier: 1,
				LastHandshakeAgeSec: intPtr(400), HandshakeTimeoutSec: intPtr(180),
			},
			wantHard: true, wantReason: "handshake_timeout",
		},
		{
			name: "wireguard never handshaked is pending, not fatal",
			status: exitplan.InterfaceStatus{
				ID: 5, Kind: exitplan.KindWireGuard, HostIface: "wg1",
				Enabled: true, OperState: "up", Carrier: 1,
			},
			wantReason: "handshake_pending",
		},
		{
			name: "wireguard without timeout falls back to default",
			status: exitplan.InterfaceStatus{
				ID: 6, Kind: exitplan.KindWireGuard, HostIface: "wg2",
				Enabled: true, OperState: "up", Carrier: 1,
				LastHandshakeAgeSec: intPtr(exitplan.DefaultHandshakeTimeoutSec + 1),
			},
			wantHard: true, wantReason: "handshake_timeout",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			verdict := EvaluateExitStatus(test.status)
			if verdict.LinkOK != test.wantLinkOK {
				t.Fatalf("LinkOK = %t, want %t", verdict.LinkOK, test.wantLinkOK)
			}
			if verdict.HardFailure != test.wantHard {
				t.Fatalf("HardFailure = %t, want %t", verdict.HardFailure, test.wantHard)
			}
			if verdict.Reason != test.wantReason {
				t.Fatalf("Reason = %q, want %q", verdict.Reason, test.wantReason)
			}
		})
	}
}

func TestExitMonitorInspectQualifiesHealthyExit(t *testing.T) {
	dir := t.TempDir()
	writeStatus(t, dir, exitplan.StatusReport{
		Generation:  1,
		GeneratedAt: time.Now(),
		Exits: []exitplan.InterfaceStatus{{
			ID: 7, Name: "wg-home", Kind: exitplan.KindWireGuard, HostIface: "wg0",
			Enabled: true, OperState: "unknown", Carrier: 1, Endpoint: "198.51.100.10:51820",
			LastHandshakeAgeSec: intPtr(12), HandshakeTimeoutSec: intPtr(180),
		}},
	})
	calls := 0
	monitor := &ExitMonitor{
		Dir:       dir,
		ListExits: singleExitFixture(7),
		Clock:     func() time.Time { return time.Unix(1000, 0) },
		ProbeFull: func(_ context.Context, request agentapi.ProbeRequest) (agentapi.ProbeResponse, error) {
			calls++
			if request.Kind != sources.KindInterface || request.ExitID != 7 {
				t.Errorf("unexpected probe request: %+v", request)
			}
			if calls == 1 && !request.ColdHandshake {
				t.Error("first probe of a wireguard exit must carry the cold-handshake hint")
			}
			if calls > 1 && request.ColdHandshake {
				t.Error("only the first probe may carry the cold-handshake hint")
			}
			return agentapi.ProbeResponse{
				CandidateID: request.CandidateID, Success: true,
				Evaluation: healthEvaluation(true, true, 82),
				Metrics:    healthMetrics(),
			}, nil
		},
	}
	if err := monitor.Inspect(context.Background()); err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	routes := monitor.ExitRoutes()
	if len(routes) != 1 {
		t.Fatalf("routes = %d, want 1", len(routes))
	}
	route := routes[0]
	if !route.Qualified || !route.UDPQualified {
		t.Fatalf("exit must be qualified for TCP and UDP: %+v", route)
	}
	if route.FailureDomain != "198.51.100.10:51820" {
		t.Fatalf("failure domain = %q, want observed endpoint", route.FailureDomain)
	}
	if route.Score != 82 {
		t.Fatalf("score = %v, want 82", route.Score)
	}
	// The second probe of the same exit must not repeat the cold-handshake hint.
	if err := monitor.Inspect(context.Background()); err != nil {
		t.Fatalf("second Inspect: %v", err)
	}
	if calls != 2 {
		t.Fatalf("probe calls = %d, want 2", calls)
	}
}

func TestExitMonitorHardFailurePublishesOnce(t *testing.T) {
	dir := t.TempDir()
	writeStatus(t, dir, exitplan.StatusReport{
		Generation:  2,
		GeneratedAt: time.Now(),
		Exits: []exitplan.InterfaceStatus{{
			ID: 8, Name: "awg-office", Kind: exitplan.KindAmneziaWG, HostIface: "awg0",
			Enabled: true, OperState: "up", Carrier: 0,
		}},
	})
	mailbox := NewHardFailureMailbox()
	monitor := &ExitMonitor{
		Dir:          dir,
		ListExits:    singleExitFixture(8),
		HardFailures: mailbox,
		Clock:        func() time.Time { return time.Unix(2000, 0) },
	}
	for range 3 {
		if err := monitor.Inspect(context.Background()); err != nil {
			t.Fatalf("Inspect: %v", err)
		}
	}
	event, ok := mailbox.Pop()
	if !ok {
		t.Fatal("hard failure event was not published")
	}
	if event.CandidateID != ExitCandidateID(8) {
		t.Fatalf("candidate = %q, want %q", event.CandidateID, ExitCandidateID(8))
	}
	routes := monitor.ExitRoutes()
	if len(routes) != 1 || routes[0].Qualified || routes[0].Reason != "carrier_down" {
		t.Fatalf("unhealthy exit state = %+v", routes)
	}
}

func TestExitMonitorMissingStatusRetractsWithoutHardFailure(t *testing.T) {
	dir := t.TempDir()
	mailbox := NewHardFailureMailbox()
	monitor := &ExitMonitor{
		Dir:          dir,
		ListExits:    singleExitFixture(7),
		HardFailures: mailbox,
		Clock:        func() time.Time { return time.Unix(3000, 0) },
	}
	// Qualify the exit first, then simulate a missing status report.
	writeStatus(t, dir, exitplan.StatusReport{
		Generation:  1,
		GeneratedAt: time.Now(),
		Exits: []exitplan.InterfaceStatus{{
			ID: 7, Name: "wg-home", Kind: exitplan.KindTun, HostIface: "tun0",
			Enabled: true, OperState: "unknown", Carrier: 1,
		}},
	})
	monitor.ProbeFull = func(_ context.Context, request agentapi.ProbeRequest) (agentapi.ProbeResponse, error) {
		return agentapi.ProbeResponse{
			CandidateID: request.CandidateID, Success: true,
			Evaluation: healthEvaluation(true, true, 70),
		}, nil
	}
	if err := monitor.Inspect(context.Background()); err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if routes := monitor.ExitRoutes(); len(routes) != 1 || !routes[0].Qualified {
		t.Fatalf("exit must qualify before the report disappears: %+v", routes)
	}
	if err := os.Remove(filepath.Join(dir, "status.json")); err != nil {
		t.Fatal(err)
	}
	if err := monitor.Inspect(context.Background()); err != nil {
		t.Fatalf("Inspect with missing status: %v", err)
	}
	for _, route := range monitor.ExitRoutes() {
		if route.Qualified {
			t.Fatalf("missing status must retract qualification: %+v", route)
		}
		if route.Reason != "status_missing" {
			t.Fatalf("reason = %q, want status_missing", route.Reason)
		}
	}
	if _, ok := mailbox.Pop(); ok {
		t.Fatal("missing status report must never become hard-failure evidence")
	}
}

func TestExitMonitorUDPQualificationRequiresExitFlag(t *testing.T) {
	dir := t.TempDir()
	writeStatus(t, dir, exitplan.StatusReport{
		Generation:  1,
		GeneratedAt: time.Now(),
		Exits: []exitplan.InterfaceStatus{{
			ID: 9, Name: "tun-office", Kind: exitplan.KindTun, HostIface: "tun0",
			Enabled: true, OperState: "unknown", Carrier: 1,
		}},
	})
	monitor := &ExitMonitor{
		Dir: dir,
		ListExits: func(context.Context) ([]store.Exit, error) {
			return []store.Exit{{
				ID: 9, Name: "tun-office", Kind: exitplan.KindTun, HostIface: "tun0",
				UDPEnabled: false, Weight: 100, Enabled: true,
			}}, nil
		},
		Clock: func() time.Time { return time.Unix(4000, 0) },
		ProbeFull: func(_ context.Context, request agentapi.ProbeRequest) (agentapi.ProbeResponse, error) {
			return agentapi.ProbeResponse{
				CandidateID: request.CandidateID, Success: true,
				Evaluation: healthEvaluation(true, true, 75),
			}, nil
		},
	}
	if err := monitor.Inspect(context.Background()); err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	routes := monitor.ExitRoutes()
	if len(routes) != 1 {
		t.Fatalf("routes = %d, want 1", len(routes))
	}
	if !routes[0].Qualified || routes[0].UDPQualified {
		t.Fatalf("udp_enabled=false must block UDP qualification: %+v", routes[0])
	}
}

func TestExitMonitorDisabledExitIsForgotten(t *testing.T) {
	dir := t.TempDir()
	writeStatus(t, dir, exitplan.StatusReport{
		Generation:  1,
		GeneratedAt: time.Now(),
		Exits:       []exitplan.InterfaceStatus{},
	})
	monitor := &ExitMonitor{
		Dir: dir,
		ListExits: func(context.Context) ([]store.Exit, error) {
			return []store.Exit{{
				ID: 10, Name: "wg-old", Kind: exitplan.KindWireGuard, HostIface: "wg9",
				Weight: 100, Enabled: false,
			}}, nil
		},
		Clock: func() time.Time { return time.Unix(5000, 0) },
	}
	if err := monitor.Inspect(context.Background()); err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if routes := monitor.ExitRoutes(); len(routes) != 0 {
		t.Fatalf("disabled exit must not be routed: %+v", routes)
	}
}

func TestExitFailureDomainPrefisions(t *testing.T) {
	manual := store.Exit{ID: 1, HostIface: "tun0", Endpoint: "manual.example:1194"}
	observed := exitplan.InterfaceStatus{HostIface: "tun0", Endpoint: "observed.example:1194"}
	if got := exitFailureDomain(manual, observed); got != "manual.example:1194" {
		t.Fatalf("manual endpoint must win: %q", got)
	}
	if got := exitFailureDomain(store.Exit{ID: 1, HostIface: "tun0"}, observed); got != "observed.example:1194" {
		t.Fatalf("observed endpoint must be used: %q", got)
	}
	if got := exitFailureDomain(store.Exit{ID: 2, HostIface: "tun1"}, exitplan.InterfaceStatus{HostIface: "tun1"}); got != "iface:tun1" {
		t.Fatalf("interface name fallback expected: %q", got)
	}
}

func TestExitCandidateIDRoundTrip(t *testing.T) {
	if got := ExitCandidateID(42); got != "exit-42" {
		t.Fatalf("candidate id = %q", got)
	}
	id, ok := ExitIDFromCandidateID("exit-42")
	if !ok || id != 42 {
		t.Fatalf("parse failed: %d %t", id, ok)
	}
	if _, ok := ExitIDFromCandidateID("cand_1"); ok {
		t.Fatal("inventory candidate ids must not parse as exits")
	}
	if _, ok := ExitIDFromCandidateID("exit-0"); ok {
		t.Fatal("exit id 0 must not parse")
	}
}

func exitsFixture() []store.Exit {
	return []store.Exit{
		{
			ID: 7, Name: "wg-home", Kind: exitplan.KindWireGuard, HostIface: "wg0",
			UDPEnabled: true, Weight: 100, Enabled: true,
		},
		{
			ID: 8, Name: "awg-office", Kind: exitplan.KindAmneziaWG, HostIface: "awg0",
			UDPEnabled: true, Weight: 100, Enabled: true,
		},
		{
			ID: 9, Name: "tun-office", Kind: exitplan.KindTun, HostIface: "tun0",
			UDPEnabled: false, Weight: 100, Enabled: true,
		},
	}
}

func singleExitFixture(id int) func(context.Context) ([]store.Exit, error) {
	return func(context.Context) ([]store.Exit, error) {
		for _, exit := range exitsFixture() {
			if exit.ID == id {
				return []store.Exit{exit}, nil
			}
		}
		return nil, nil
	}
}
