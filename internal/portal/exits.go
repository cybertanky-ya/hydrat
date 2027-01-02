package portal

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cybertanky-ya/hydrat/internal/store"
)

// ExitAdminView is the enriched admin representation of one host-managed
// interface exit. It merges the store row with runtime state observed by the
// exit monitor, the host status report, the agent veth health and current
// client assignments.
type ExitAdminView struct {
	ID                  int    `json:"id"`
	Name                string `json:"name"`
	Kind                string `json:"kind"`
	HostIface           string `json:"host_iface"`
	Enabled             bool   `json:"enabled"`
	UDPEnabled          bool   `json:"udp_enabled"`
	Weight              int    `json:"weight"`
	MTU                 *int   `json:"mtu,omitempty"`
	Endpoint            string `json:"endpoint"`
	HandshakeTimeoutSec *int   `json:"handshake_timeout_sec,omitempty"`
	Mark                int    `json:"mark"`
	TableID             int    `json:"table_id"`

	Carrier             *int   `json:"carrier,omitempty"`
	OperState           string `json:"operstate,omitempty"`
	EndpointObserved    string `json:"endpoint_observed,omitempty"`
	LastHandshakeAgeSec *int   `json:"last_handshake_age_sec,omitempty"`
	HandshakeStatus     string `json:"handshake_status,omitempty"`

	TCPQualified   bool       `json:"tcp_qualified"`
	UDPQualified   bool       `json:"udp_qualified"`
	LatencyMS      *float64   `json:"latency_ms,omitempty"`
	ThroughputMbps *float64   `json:"throughput_mbps,omitempty"`
	Score          *float64   `json:"score,omitempty"`
	QoEStatus      string     `json:"qoe_status,omitempty"`
	QoEEffectiveMS *int       `json:"qoe_effective_ms,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	LastProbeAt    *time.Time `json:"last_probe_at,omitempty"`

	AssignedClients []string `json:"assigned_clients"`

	VethExists  bool `json:"veth_exists"`
	VethUp      bool `json:"veth_up"`
	VethCarrier int  `json:"veth_carrier"`
}

// ExitCreateInput is the request body for creating an exit.
type ExitCreateInput struct {
	Name                string `json:"name"`
	Kind                string `json:"kind"`
	HostIface           string `json:"host_iface"`
	Endpoint            string `json:"endpoint"`
	HandshakeTimeoutSec *int   `json:"handshake_timeout_sec,omitempty"`
	MTU                 *int   `json:"mtu,omitempty"`
	Weight              int    `json:"weight"`
	UDPEnabled          bool   `json:"udp_enabled"`
	Enabled             *bool  `json:"enabled,omitempty"`
}

// ExitUpdateInput is the request body for patching an exit. Nil pointers
// leave the corresponding field unchanged.
type ExitUpdateInput struct {
	Name                *string `json:"name,omitempty"`
	Kind                *string `json:"kind,omitempty"`
	HostIface           *string `json:"host_iface,omitempty"`
	Endpoint            *string `json:"endpoint,omitempty"`
	HandshakeTimeoutSec *int    `json:"handshake_timeout_sec,omitempty"`
	MTU                 *int    `json:"mtu,omitempty"`
	Weight              *int    `json:"weight,omitempty"`
	UDPEnabled          *bool   `json:"udp_enabled,omitempty"`
	Enabled             *bool   `json:"enabled,omitempty"`
}

// HostInterfaceInventory is one host interface reported by the exit router
// inventory, annotated with whether an exit already claims it.
type HostInterfaceInventory struct {
	Name           string `json:"name"`
	Occupied       bool   `json:"occupied"`
	OccupiedByID   int    `json:"occupied_by_id,omitempty"`
	OccupiedByName string `json:"occupied_by_name,omitempty"`
}

// ProbeTriggerResult acknowledges an out-of-band full probe request.
type ProbeTriggerResult struct {
	Triggered   bool   `json:"triggered"`
	CandidateID string `json:"candidate_id"`
}

// ExitProvider is the controller-side capability the portal exits API needs.
// The concrete adapter lives in cmd/hydrat and combines the store, exit
// monitor, plan writer and agent health.
type ExitProvider interface {
	ListExits(ctx context.Context) ([]ExitAdminView, error)
	CreateExit(ctx context.Context, input ExitCreateInput) (ExitAdminView, error)
	UpdateExit(ctx context.Context, id int, input ExitUpdateInput) (ExitAdminView, error)
	DeleteExit(ctx context.Context, id int) error
	TriggerProbe(ctx context.Context, id int) (ProbeTriggerResult, error)
	ListInventory(ctx context.Context) ([]HostInterfaceInventory, error)
}

func (server *Server) listExits(response http.ResponseWriter, request *http.Request) {
	if server.exits == nil {
		writeError(response, http.StatusServiceUnavailable, "exit management is unavailable")
		return
	}
	views, err := server.exits.ListExits(request.Context())
	if err != nil {
		writeError(response, http.StatusInternalServerError, "exit list failed: "+err.Error())
		return
	}
	writeJSON(response, http.StatusOK, map[string]any{"exits": views})
}

func (server *Server) listExitInventory(response http.ResponseWriter, request *http.Request) {
	if server.exits == nil {
		writeError(response, http.StatusServiceUnavailable, "exit management is unavailable")
		return
	}
	inventory, err := server.exits.ListInventory(request.Context())
	if err != nil {
		writeError(response, http.StatusInternalServerError, "inventory lookup failed: "+err.Error())
		return
	}
	writeJSON(response, http.StatusOK, map[string]any{"inventory": inventory})
}

func (server *Server) createExit(response http.ResponseWriter, request *http.Request) {
	if server.exits == nil {
		writeError(response, http.StatusServiceUnavailable, "exit management is unavailable")
		return
	}
	var body ExitCreateInput
	if !server.decodeJSON(response, request, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeError(response, http.StatusBadRequest, "name is required")
		return
	}
	view, err := server.exits.CreateExit(request.Context(), body)
	if err != nil {
		writeError(response, http.StatusConflict, err.Error())
		return
	}
	writeJSON(response, http.StatusCreated, view)
}

func (server *Server) updateExit(response http.ResponseWriter, request *http.Request) {
	if server.exits == nil {
		writeError(response, http.StatusServiceUnavailable, "exit management is unavailable")
		return
	}
	id, ok := server.exitIDParam(response, request)
	if !ok {
		return
	}
	var body ExitUpdateInput
	if !server.decodeJSON(response, request, &body) {
		return
	}
	if body.Name != nil {
		trimmed := strings.TrimSpace(*body.Name)
		body.Name = &trimmed
		if trimmed == "" {
			writeError(response, http.StatusBadRequest, "name must not be empty")
			return
		}
	}
	view, err := server.exits.UpdateExit(request.Context(), id, body)
	if err != nil {
		writeExitMutationError(response, err)
		return
	}
	writeJSON(response, http.StatusOK, view)
}

func (server *Server) deleteExit(response http.ResponseWriter, request *http.Request) {
	if server.exits == nil {
		writeError(response, http.StatusServiceUnavailable, "exit management is unavailable")
		return
	}
	id, ok := server.exitIDParam(response, request)
	if !ok {
		return
	}
	if err := server.exits.DeleteExit(request.Context(), id); err != nil {
		writeExitMutationError(response, err)
		return
	}
	response.WriteHeader(http.StatusNoContent)
}

func (server *Server) triggerExitProbe(response http.ResponseWriter, request *http.Request) {
	if server.exits == nil {
		writeError(response, http.StatusServiceUnavailable, "exit management is unavailable")
		return
	}
	id, ok := server.exitIDParam(response, request)
	if !ok {
		return
	}
	result, err := server.exits.TriggerProbe(request.Context(), id)
	if err != nil {
		writeExitMutationError(response, err)
		return
	}
	writeJSON(response, http.StatusAccepted, result)
}

func (server *Server) exitIDParam(response http.ResponseWriter, request *http.Request) (int, bool) {
	id, err := strconv.Atoi(request.PathValue("id"))
	if err != nil {
		writeError(response, http.StatusBadRequest, "exit id must be an integer")
		return 0, false
	}
	return id, true
}

// writeExitMutationError maps a registry mutation failure onto the right
// status: a missing exit is 404, anything else (validation, conflict) is 409.
func writeExitMutationError(response http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrExitNotFound) {
		writeError(response, http.StatusNotFound, err.Error())
		return
	}
	writeError(response, http.StatusConflict, err.Error())
}
