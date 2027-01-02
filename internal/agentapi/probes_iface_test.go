package agentapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cybertanky-ya/hydrat/internal/sources"
)

func TestValidateProbeRequestInterfaceExit(t *testing.T) {
	valid := ProbeRequest{
		CandidateID: "exit-42", Kind: sources.KindInterface, Payload: "42", ExitID: 42,
	}
	if err := validateProbeRequest(valid); err != nil {
		t.Fatalf("valid iface request rejected: %v", err)
	}
	for _, id := range []int{0, -1, 1000} {
		request := valid
		request.ExitID = id
		if err := validateProbeRequest(request); err == nil {
			t.Fatalf("exit_id %d must be rejected", id)
		}
	}
	missing := valid
	missing.Payload = ""
	if err := validateProbeRequest(missing); err == nil {
		t.Fatal("iface payload is required")
	}
	onion := valid
	onion.Onion = true
	if err := validateProbeRequest(onion); err == nil {
		t.Fatal("iface exits cannot carry onion scope")
	}
	coldVLESS := ProbeRequest{
		CandidateID: "c", Kind: sources.KindVLESS, Payload: "p", ColdHandshake: true,
	}
	if err := validateProbeRequest(coldVLESS); err == nil {
		t.Fatal("cold_handshake is only valid for interface exits")
	}
	coldIface := valid
	coldIface.ColdHandshake = true
	if err := validateProbeRequest(coldIface); err != nil {
		t.Fatalf("cold_handshake must be accepted for iface: %v", err)
	}
}

type ifaceEchoProbeRunner struct {
	last ProbeRequest
	mode ProbeMode
}

func (runner *ifaceEchoProbeRunner) Probe(
	_ context.Context, mode ProbeMode, request ProbeRequest,
) (ProbeResponse, error) {
	runner.mode = mode
	runner.last = request
	return ProbeResponse{CandidateID: request.CandidateID, Success: true}, nil
}

type stubExitLink struct{ status ExitLinkStatus }

func (link stubExitLink) ExitLink() ExitLinkStatus { return link.status }

func TestProbeAPIAcceptsInterfaceExit(t *testing.T) {
	runner := &ifaceEchoProbeRunner{}
	handler := NewServer(&recordingApplier{}, 4096, WithProbeRunner(runner))
	response, err := sendProbeHandler(context.Background(), handler, "/v1/probes/fast", ProbeRequest{
		CandidateID: "exit-42", Kind: sources.KindInterface, Payload: "42", ExitID: 42,
	})
	if err != nil {
		t.Fatalf("iface fast probe: %v", err)
	}
	if !response.Success || response.CandidateID != "exit-42" {
		t.Fatalf("unexpected response: %+v", response)
	}
	if runner.mode != ProbeModeFast || runner.last.ExitID != 42 {
		t.Fatalf("runner received %+v mode=%s", runner.last, runner.mode)
	}
}

func TestProbeAPIRejectsInterfaceExitWithoutExitID(t *testing.T) {
	handler := NewServer(&recordingApplier{}, 4096,
		WithProbeRunner(&ifaceEchoProbeRunner{}))
	body, err := json.Marshal(ProbeRequest{
		CandidateID: "exit-1", Kind: sources.KindInterface, Payload: "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/probes/fast", bytes.NewReader(body))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
}

func TestHealthEndpointExposesExitLink(t *testing.T) {
	handler := NewServer(&recordingApplier{}, 4096,
		WithExitLink(stubExitLink{status: ExitLinkStatus{
			Interface: "veth-hy-c", Exists: true, Up: true, Carrier: 1,
		}}))
	request := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	var payload struct {
		ExitLink *ExitLinkStatus `json:"exit_link"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ExitLink == nil || !payload.ExitLink.Exists || payload.ExitLink.Carrier != 1 {
		t.Fatalf("exit_link missing or wrong: %+v", payload.ExitLink)
	}
}
