package main

import (
	"testing"

	"github.com/cybertanky-ya/hydrat/internal/agentapi"
	"github.com/cybertanky-ya/hydrat/internal/controller"
	"github.com/cybertanky-ya/hydrat/internal/exitplan"
	"github.com/cybertanky-ya/hydrat/internal/store"
)

func intPtr(value int) *int { return &value }

func TestExitHandshakeStatus(t *testing.T) {
	tests := []struct {
		name   string
		kind   string
		status exitplan.InterfaceStatus
		want   string
	}{
		{name: "carrier down", kind: exitplan.KindWireGuard,
			status: exitplan.InterfaceStatus{Carrier: 0, OperState: "up"}, want: "down"},
		{name: "operstate down", kind: exitplan.KindTun,
			status: exitplan.InterfaceStatus{Carrier: 1, OperState: "down"}, want: "down"},
		{name: "tun link only", kind: exitplan.KindTun,
			status: exitplan.InterfaceStatus{Carrier: 1, OperState: "unknown"}, want: "none"},
		{name: "wireguard pending", kind: exitplan.KindWireGuard,
			status: exitplan.InterfaceStatus{Carrier: 1, OperState: "unknown"}, want: "pending"},
		{name: "wireguard ok", kind: exitplan.KindWireGuard,
			status: exitplan.InterfaceStatus{Carrier: 1, OperState: "up", LastHandshakeAgeSec: intPtr(10), HandshakeTimeoutSec: intPtr(180)}, want: "ok"},
		{name: "amneziawg timeout", kind: exitplan.KindAmneziaWG,
			status: exitplan.InterfaceStatus{Carrier: 1, OperState: "up", LastHandshakeAgeSec: intPtr(400), HandshakeTimeoutSec: intPtr(180)}, want: "timeout"},
		{name: "wireguard default timeout", kind: exitplan.KindWireGuard,
			status: exitplan.InterfaceStatus{Carrier: 1, OperState: "up", LastHandshakeAgeSec: intPtr(exitplan.DefaultHandshakeTimeoutSec + 1)}, want: "timeout"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := exitHandshakeStatus(test.kind, test.status); got != test.want {
				t.Fatalf("exitHandshakeStatus(%q, %+v) = %q, want %q", test.kind, test.status, got, test.want)
			}
		})
	}
}

func TestBuildExitViewMergesEnrichment(t *testing.T) {
	latency := 33.0
	throughput := 12.5
	score := 88.0
	enrichment := exitEnrichment{
		routeByID: map[int]controller.ExitRouteState{
			5: {ID: 5, Qualified: true, UDPQualified: true, LatencyMS: latency, ThroughputMbps: throughput, Score: score, Reason: ""},
		},
		statusByID: map[int]exitplan.InterfaceStatus{
			5: {ID: 5, Carrier: 1, OperState: "up", Endpoint: "198.51.100.1:51820", LastHandshakeAgeSec: intPtr(20)},
		},
		veth: agentapi.ExitLinkStatus{Interface: "veth-hy-c", Exists: true, Up: true, Carrier: 1},
		assignedByExit: map[int][]string{
			5: {"alice", "bob"},
		},
	}
	view := buildExitView(store.Exit{
		ID: 5, Name: "wg-home", Kind: exitplan.KindWireGuard, HostIface: "wg0",
		Mark: 0x48590005, TableID: 4405, UDPEnabled: true, Weight: 100, Enabled: true,
	}, enrichment)

	if view.ID != 5 || view.Name != "wg-home" || view.Mark != 0x48590005 || view.TableID != 4405 {
		t.Fatalf("store fields lost: %+v", view)
	}
	if view.Carrier == nil || *view.Carrier != 1 || view.OperState != "up" {
		t.Fatalf("status enrichment lost: %+v", view)
	}
	if view.EndpointObserved != "198.51.100.1:51820" {
		t.Fatalf("observed endpoint lost: %+v", view)
	}
	if view.HandshakeStatus != "ok" {
		t.Fatalf("handshake status = %q, want ok", view.HandshakeStatus)
	}
	if !view.TCPQualified || !view.UDPQualified {
		t.Fatalf("qualification lost: %+v", view)
	}
	if view.LatencyMS == nil || *view.LatencyMS != latency {
		t.Fatalf("latency lost: %+v", view)
	}
	if view.ThroughputMbps == nil || *view.ThroughputMbps != throughput {
		t.Fatalf("throughput lost: %+v", view)
	}
	if view.Score == nil || *view.Score != score {
		t.Fatalf("score lost: %+v", view)
	}
	if len(view.AssignedClients) != 2 || view.AssignedClients[0] != "alice" || view.AssignedClients[1] != "bob" {
		t.Fatalf("assignments lost: %+v", view)
	}
	if !view.VethExists || !view.VethUp || view.VethCarrier != 1 {
		t.Fatalf("veth enrichment lost: %+v", view)
	}
}

func TestBuildExitViewDefaultsAssignedClientsToEmpty(t *testing.T) {
	view := buildExitView(store.Exit{ID: 1, Name: "x", Kind: exitplan.KindTun, HostIface: "tun0"}, exitEnrichment{})
	if view.AssignedClients == nil {
		t.Fatal("AssignedClients must serialize as [] not null")
	}
	if len(view.AssignedClients) != 0 {
		t.Fatalf("assigned clients = %+v", view.AssignedClients)
	}
	if view.Carrier != nil || view.HandshakeStatus != "" {
		t.Fatalf("missing status must leave link fields empty: %+v", view)
	}
}
