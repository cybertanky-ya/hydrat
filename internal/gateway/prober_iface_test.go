package gateway

import (
	"context"
	"testing"
	"time"

	"github.com/cybertanky-ya/hydrat/internal/agentapi"
	"github.com/cybertanky-ya/hydrat/internal/sources"
)

type stubExitLinkChecker struct{ ready bool }

func (checker stubExitLinkChecker) Ready() bool { return checker.ready }

func ifaceProbeRequest() agentapi.ProbeRequest {
	return agentapi.ProbeRequest{
		CandidateID: "exit-42", Kind: sources.KindInterface,
		Payload: "42", ExitID: 42,
	}
}

// A missing veth or lost carrier must fail interface-exit probes closed as an
// infrastructure condition before any probe runtime work is attempted.
func TestProberIfaceFailsClosedWithoutExitLink(t *testing.T) {
	for _, mode := range []agentapi.ProbeMode{
		agentapi.ProbeModeFast, agentapi.ProbeModeFull, agentapi.ProbeModeQoE,
	} {
		prober := &Prober{exitLink: stubExitLinkChecker{ready: false}}
		response, err := prober.Probe(context.Background(), mode, ifaceProbeRequest())
		if err != nil {
			t.Fatalf("mode %s: unexpected error: %v", mode, err)
		}
		if response.Success {
			t.Fatalf("mode %s: probe must not succeed", mode)
		}
		if response.FailureClass != agentapi.FailureInfrastructure {
			t.Fatalf("mode %s: failure class = %q, want infrastructure", mode, response.FailureClass)
		}
		if response.ErrorCode != "veth_unavailable" {
			t.Fatalf("mode %s: error code = %q", mode, response.ErrorCode)
		}
		if response.CandidateID != "exit-42" {
			t.Fatalf("mode %s: candidate = %q", mode, response.CandidateID)
		}
	}
}

// With a healthy link the request must proceed past the gate (a canceled
// context proves the slot wait was reached without touching nil runtime).
func TestProberIfaceProceedsWithHealthyExitLink(t *testing.T) {
	// An empty (nil) slot pool blocks until the context is done, which proves
	// the veth gate passed and the probe reached slot admission.
	prober := &Prober{exitLink: stubExitLinkChecker{ready: true}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := prober.Probe(ctx, agentapi.ProbeModeFast, ifaceProbeRequest()); err == nil {
		t.Fatal("canceled context must surface from the slot wait")
	}
}

func TestProberColdHandshakePause(t *testing.T) {
	prober := &Prober{coldHandshakeRetry: 20 * time.Millisecond}
	started := time.Now()
	if err := prober.coldHandshakePause(context.Background()); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if time.Since(started) < 20*time.Millisecond {
		t.Fatal("pause returned before the configured delay")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := prober.coldHandshakePause(ctx); err == nil {
		t.Fatal("canceled pause must return the context error")
	}
}

func TestProberExitLinkReadyWithoutChecker(t *testing.T) {
	// Without a configured checker the gate stays open; production wiring
	// always installs the veth monitor when exits are enabled.
	prober := &Prober{}
	if !prober.exitLinkReady() {
		t.Fatal("nil checker must not block probes")
	}
}
