package portal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/cybertanky-ya/hydrat/internal/store"
)

// fakeExitProvider records the calls the exits API makes and replays canned
// responses, mirroring the controllerExitManager contract.
type fakeExitProvider struct {
	exits     []ExitAdminView
	inventory []HostInterfaceInventory
	created   ExitCreateInput
	updated   ExitUpdateInput
	updatedID int
	deletedID int
	probedID  int
	createErr error
	updateErr error
	deleteErr error
	probeErr  error
	listErr   error
}

func (fake *fakeExitProvider) ListExits(context.Context) ([]ExitAdminView, error) {
	if fake.listErr != nil {
		return nil, fake.listErr
	}
	return fake.exits, nil
}

func (fake *fakeExitProvider) CreateExit(_ context.Context, input ExitCreateInput) (ExitAdminView, error) {
	fake.created = input
	if fake.createErr != nil {
		return ExitAdminView{}, fake.createErr
	}
	return ExitAdminView{ID: 1, Name: input.Name, Kind: input.Kind, HostIface: input.HostIface, Enabled: true}, nil
}

func (fake *fakeExitProvider) UpdateExit(_ context.Context, id int, input ExitUpdateInput) (ExitAdminView, error) {
	fake.updatedID = id
	fake.updated = input
	if fake.updateErr != nil {
		return ExitAdminView{}, fake.updateErr
	}
	return ExitAdminView{ID: id, Name: *input.Name}, nil
}

func (fake *fakeExitProvider) DeleteExit(_ context.Context, id int) error {
	fake.deletedID = id
	return fake.deleteErr
}

func (fake *fakeExitProvider) TriggerProbe(_ context.Context, id int) (ProbeTriggerResult, error) {
	fake.probedID = id
	if fake.probeErr != nil {
		return ProbeTriggerResult{}, fake.probeErr
	}
	return ProbeTriggerResult{Triggered: true, CandidateID: "exit-" + strconv.Itoa(id)}, nil
}

func (fake *fakeExitProvider) ListInventory(context.Context) ([]HostInterfaceInventory, error) {
	return fake.inventory, nil
}

func exitsHandler(t *testing.T, provider ExitProvider) http.Handler {
	t.Helper()
	return New(ServerConfig{Store: testStore(t), AdminPassword: "secret", Exits: provider})
}

func TestListExitsReturnsEnrichedViews(t *testing.T) {
	latency := 42.5
	throughput := 18.2
	carrier := 1
	provider := &fakeExitProvider{exits: []ExitAdminView{{
		ID: 1, Name: "wg-home", Kind: "wireguard", HostIface: "wg0",
		Enabled: true, UDPEnabled: true, Weight: 100,
		Mark: 0x48590001, TableID: 4401,
		Carrier: &carrier, OperState: "unknown", HandshakeStatus: "ok",
		TCPQualified: true, UDPQualified: true,
		LatencyMS: &latency, ThroughputMbps: &throughput,
		AssignedClients: []string{"alice"},
		VethExists:      true, VethUp: true, VethCarrier: 1,
	}}}
	handler := exitsHandler(t, provider)

	response := adminRequest(t, handler, http.MethodGet, "/api/admin/exits", "secret", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Exits []ExitAdminView `json:"exits"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Exits) != 1 {
		t.Fatalf("exits=%d want 1", len(payload.Exits))
	}
	view := payload.Exits[0]
	if view.Name != "wg-home" || view.Mark != 0x48590001 || view.TableID != 4401 {
		t.Fatalf("view=%+v", view)
	}
	if view.Carrier == nil || *view.Carrier != 1 || view.HandshakeStatus != "ok" {
		t.Fatalf("link enrichment lost: %+v", view)
	}
	if !view.TCPQualified || !view.UDPQualified || view.LatencyMS == nil || *view.LatencyMS != 42.5 {
		t.Fatalf("probe enrichment lost: %+v", view)
	}
	if len(view.AssignedClients) != 1 || view.AssignedClients[0] != "alice" {
		t.Fatalf("assignments lost: %+v", view)
	}
	if !view.VethExists || !view.VethUp || view.VethCarrier != 1 {
		t.Fatalf("veth enrichment lost: %+v", view)
	}
}

func TestCreateExitValidatesNameAndDelegates(t *testing.T) {
	provider := &fakeExitProvider{}
	handler := exitsHandler(t, provider)

	empty := adminRequest(t, handler, http.MethodPost, "/api/admin/exits", "secret", map[string]any{
		"name": "   ", "kind": "wireguard", "host_iface": "wg0",
	})
	if empty.Code != http.StatusBadRequest {
		t.Fatalf("empty name status=%d want 400", empty.Code)
	}

	created := adminRequest(t, handler, http.MethodPost, "/api/admin/exits", "secret", map[string]any{
		"name": "wg-home", "kind": "wireguard", "host_iface": "wg0", "udp_enabled": true,
	})
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	if provider.created.Name != "wg-home" || provider.created.Kind != "wireguard" || !provider.created.UDPEnabled {
		t.Fatalf("provider received %+v", provider.created)
	}
}

func TestCreateExitSurfacesStoreConflict(t *testing.T) {
	provider := &fakeExitProvider{createErr: store.ErrExitNotFound}
	handler := exitsHandler(t, provider)
	response := adminRequest(t, handler, http.MethodPost, "/api/admin/exits", "secret", map[string]any{
		"name": "wg-home", "kind": "wireguard", "host_iface": "wg0",
	})
	if response.Code != http.StatusConflict {
		t.Fatalf("status=%d want 409", response.Code)
	}
}

func TestUpdateExitParsesPatchAndDelegates(t *testing.T) {
	provider := &fakeExitProvider{}
	handler := exitsHandler(t, provider)
	enabled := false
	response := adminRequest(t, handler, http.MethodPatch, "/api/admin/exits/7", "secret", map[string]any{
		"name": "renamed", "enabled": enabled, "weight": 50,
	})
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if provider.updatedID != 7 {
		t.Fatalf("updatedID=%d want 7", provider.updatedID)
	}
	if provider.updated.Name == nil || *provider.updated.Name != "renamed" {
		t.Fatalf("name patch lost: %+v", provider.updated)
	}
	if provider.updated.Enabled == nil || *provider.updated.Enabled {
		t.Fatalf("enabled patch lost: %+v", provider.updated)
	}
	if provider.updated.Weight == nil || *provider.updated.Weight != 50 {
		t.Fatalf("weight patch lost: %+v", provider.updated)
	}
}

func TestUpdateExitMissingReturnsNotFound(t *testing.T) {
	provider := &fakeExitProvider{updateErr: store.ErrExitNotFound}
	handler := exitsHandler(t, provider)
	response := adminRequest(t, handler, http.MethodPatch, "/api/admin/exits/42", "secret", map[string]any{
		"name": "ghost",
	})
	if response.Code != http.StatusNotFound {
		t.Fatalf("status=%d want 404", response.Code)
	}
}

func TestUpdateExitRejectsNonIntegerID(t *testing.T) {
	handler := exitsHandler(t, &fakeExitProvider{})
	response := adminRequest(t, handler, http.MethodPatch, "/api/admin/exits/abc", "secret", map[string]any{
		"name": "x",
	})
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want 400", response.Code)
	}
}

func TestDeleteExitDelegates(t *testing.T) {
	provider := &fakeExitProvider{}
	handler := exitsHandler(t, provider)
	response := adminRequest(t, handler, http.MethodDelete, "/api/admin/exits/9", "secret", nil)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status=%d want 204", response.Code)
	}
	if provider.deletedID != 9 {
		t.Fatalf("deletedID=%d want 9", provider.deletedID)
	}
}

func TestTriggerProbeReturnsAcknowledgement(t *testing.T) {
	provider := &fakeExitProvider{}
	handler := exitsHandler(t, provider)
	response := adminRequest(t, handler, http.MethodPost, "/api/admin/exits/3/probe", "secret", nil)
	if response.Code != http.StatusAccepted {
		t.Fatalf("status=%d want 202", response.Code)
	}
	if provider.probedID != 3 {
		t.Fatalf("probedID=%d want 3", provider.probedID)
	}
	var payload ProbeTriggerResult
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Triggered || payload.CandidateID != "exit-3" {
		t.Fatalf("payload=%+v", payload)
	}
}

func TestListExitInventoryMarksOccupied(t *testing.T) {
	provider := &fakeExitProvider{inventory: []HostInterfaceInventory{
		{Name: "wg0", Occupied: true, OccupiedByID: 1, OccupiedByName: "wg-home"},
		{Name: "tun0"},
	}}
	handler := exitsHandler(t, provider)
	response := adminRequest(t, handler, http.MethodGet, "/api/admin/exits/inventory", "secret", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Inventory []HostInterfaceInventory `json:"inventory"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Inventory) != 2 {
		t.Fatalf("inventory=%d want 2", len(payload.Inventory))
	}
	if !payload.Inventory[0].Occupied || payload.Inventory[0].OccupiedByID != 1 {
		t.Fatalf("occupied flag lost: %+v", payload.Inventory[0])
	}
	if payload.Inventory[1].Occupied {
		t.Fatalf("free interface marked occupied: %+v", payload.Inventory[1])
	}
}

func TestExitsRequireAdminAuth(t *testing.T) {
	handler := exitsHandler(t, &fakeExitProvider{})
	request := httptest.NewRequest(http.MethodGet, "/api/admin/exits", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want 401", response.Code)
	}
}

func TestExitsUnavailableWithoutProvider(t *testing.T) {
	handler := New(ServerConfig{Store: testStore(t), AdminPassword: "secret"})
	response := adminRequest(t, handler, http.MethodGet, "/api/admin/exits", "secret", nil)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want 503", response.Code)
	}
}
