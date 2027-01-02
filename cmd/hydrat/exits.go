package main

import (
	"context"
	"errors"
	"log"

	"github.com/cybertanky-ya/hydrat/internal/agentapi"
	"github.com/cybertanky-ya/hydrat/internal/controller"
	"github.com/cybertanky-ya/hydrat/internal/exitplan"
	"github.com/cybertanky-ya/hydrat/internal/portal"
	"github.com/cybertanky-ya/hydrat/internal/store"
)

// controllerExitManager adapts the controller exits registry, exit monitor,
// plan writer and agent health into the portal.ExitProvider contract. It lives
// in the cmd package (like controllerRoutingManager) so it can see both the
// portal view types and the controller internals without a dependency cycle.
type controllerExitManager struct {
	store    *store.Store
	monitor  *controller.ExitMonitor
	plans    *controller.ExitPlanWriter
	agent    *agentapi.Client
	exitsDir string
}

var _ portal.ExitProvider = (*controllerExitManager)(nil)

// exitEnrichment is a snapshot of the runtime sources merged into each exit
// view: monitor route states, the host status report, the agent veth health
// and the current client assignments.
type exitEnrichment struct {
	routeByID      map[int]controller.ExitRouteState
	statusByID     map[int]exitplan.InterfaceStatus
	veth           agentapi.ExitLinkStatus
	assignedByExit map[int][]string
}

func (m *controllerExitManager) loadEnrichment(ctx context.Context) exitEnrichment {
	enrichment := exitEnrichment{
		routeByID:      make(map[int]controller.ExitRouteState),
		statusByID:     make(map[int]exitplan.InterfaceStatus),
		assignedByExit: make(map[int][]string),
	}
	if m.monitor != nil {
		for _, state := range m.monitor.ExitRoutes() {
			enrichment.routeByID[state.ID] = state
		}
	}
	// A missing or stale status report only means the host script has not
	// published one yet; the admin view simply omits the link columns.
	if report, err := exitplan.ReadStatus(m.exitsDir, 0); err == nil {
		for _, entry := range report.Exits {
			enrichment.statusByID[entry.ID] = entry
		}
	}
	if m.agent != nil {
		// An unreachable agent is reported as an absent veth, not an error:
		// the rest of the exit list must still render.
		if veth, err := m.agent.ExitLink(ctx); err == nil {
			enrichment.veth = veth
		}
	}
	assignments, err := m.store.ListAssignments(ctx)
	if err == nil {
		clients, err := m.store.ListClients(ctx)
		if err == nil {
			nameByID := make(map[string]string, len(clients))
			for _, client := range clients {
				nameByID[client.ID] = client.Name
			}
			for _, assignment := range assignments {
				for _, outbound := range []string{assignment.TCPOutbound, assignment.UDPOutbound} {
					exitID, ok := controller.ExitIDFromCandidateID(outbound)
					if !ok {
						continue
					}
					name := nameByID[assignment.ClientID]
					if name == "" {
						name = assignment.ClientID
					}
					enrichment.assignedByExit[exitID] = append(enrichment.assignedByExit[exitID], name)
				}
			}
		}
	}
	for exitID, names := range enrichment.assignedByExit {
		seen := make(map[string]struct{}, len(names))
		unique := make([]string, 0, len(names))
		for _, name := range names {
			if _, exists := seen[name]; !exists {
				seen[name] = struct{}{}
				unique = append(unique, name)
			}
		}
		enrichment.assignedByExit[exitID] = unique
	}
	return enrichment
}

func (m *controllerExitManager) ListExits(ctx context.Context) ([]portal.ExitAdminView, error) {
	exits, err := m.store.ListExits(ctx)
	if err != nil {
		return nil, err
	}
	enrichment := m.loadEnrichment(ctx)
	views := make([]portal.ExitAdminView, 0, len(exits))
	for _, exit := range exits {
		views = append(views, buildExitView(exit, enrichment))
	}
	return views, nil
}

func (m *controllerExitManager) CreateExit(ctx context.Context, input portal.ExitCreateInput) (portal.ExitAdminView, error) {
	id, err := m.store.AllocateFreeExitID(ctx)
	if err != nil {
		return portal.ExitAdminView{}, err
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	exit := store.Exit{
		ID:                  id,
		Name:                input.Name,
		Kind:                input.Kind,
		HostIface:           input.HostIface,
		Endpoint:            input.Endpoint,
		HandshakeTimeoutSec: input.HandshakeTimeoutSec,
		MTU:                 input.MTU,
		Weight:              input.Weight,
		UDPEnabled:          input.UDPEnabled,
		Enabled:             enabled,
	}
	if err := m.store.CreateExit(ctx, exit); err != nil {
		return portal.ExitAdminView{}, err
	}
	m.syncPlans(ctx, "create")
	saved, err := m.store.GetExit(ctx, id)
	if err != nil {
		return portal.ExitAdminView{}, err
	}
	return buildExitView(saved, m.loadEnrichment(ctx)), nil
}

func (m *controllerExitManager) UpdateExit(ctx context.Context, id int, input portal.ExitUpdateInput) (portal.ExitAdminView, error) {
	patch := store.ExitPatch{
		Name:                input.Name,
		Kind:                input.Kind,
		HostIface:           input.HostIface,
		MTU:                 input.MTU,
		Endpoint:            input.Endpoint,
		HandshakeTimeoutSec: input.HandshakeTimeoutSec,
		UDPEnabled:          input.UDPEnabled,
		Weight:              input.Weight,
		Enabled:             input.Enabled,
	}
	if err := m.store.UpdateExit(ctx, id, patch); err != nil {
		return portal.ExitAdminView{}, err
	}
	m.syncPlans(ctx, "update")
	saved, err := m.store.GetExit(ctx, id)
	if err != nil {
		return portal.ExitAdminView{}, err
	}
	return buildExitView(saved, m.loadEnrichment(ctx)), nil
}

func (m *controllerExitManager) DeleteExit(ctx context.Context, id int) error {
	if err := m.store.DeleteExit(ctx, id); err != nil {
		return err
	}
	m.syncPlans(ctx, "delete")
	return nil
}

func (m *controllerExitManager) TriggerProbe(ctx context.Context, id int) (portal.ProbeTriggerResult, error) {
	exit, err := m.store.GetExit(ctx, id)
	if err != nil {
		return portal.ProbeTriggerResult{}, err
	}
	if _, err := m.monitor.ProbeNow(ctx, exit); err != nil {
		return portal.ProbeTriggerResult{}, err
	}
	return portal.ProbeTriggerResult{
		Triggered:   true,
		CandidateID: controller.ExitCandidateID(id),
	}, nil
}

func (m *controllerExitManager) ListInventory(ctx context.Context) ([]portal.HostInterfaceInventory, error) {
	inventory, err := exitplan.ReadInventory(m.exitsDir)
	if err != nil {
		if errors.Is(err, exitplan.ErrInventoryMissing) {
			return []portal.HostInterfaceInventory{}, nil
		}
		return nil, err
	}
	exits, err := m.store.ListExits(ctx)
	if err != nil {
		return nil, err
	}
	occupiedByID := make(map[string]int, len(exits))
	occupiedByName := make(map[string]string, len(exits))
	for _, exit := range exits {
		occupiedByID[exit.HostIface] = exit.ID
		occupiedByName[exit.HostIface] = exit.Name
	}
	result := make([]portal.HostInterfaceInventory, 0, len(inventory.HostInterfaces))
	for _, name := range inventory.HostInterfaces {
		item := portal.HostInterfaceInventory{Name: name}
		if exitID, exists := occupiedByID[name]; exists {
			item.Occupied = true
			item.OccupiedByID = exitID
			item.OccupiedByName = occupiedByName[name]
		}
		result = append(result, item)
	}
	return result, nil
}

// syncPlans rewrites plan.json immediately after a registry mutation so the
// host script picks the change up without waiting for the 30s ticker. A sync
// failure is logged, not fatal: the registry row is already durable.
func (m *controllerExitManager) syncPlans(ctx context.Context, action string) {
	if m.plans == nil {
		return
	}
	if _, err := m.plans.Sync(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("exit plan sync after %s: %v", action, err)
	}
}

func buildExitView(exit store.Exit, enrichment exitEnrichment) portal.ExitAdminView {
	assigned := enrichment.assignedByExit[exit.ID]
	if assigned == nil {
		assigned = []string{}
	}
	view := portal.ExitAdminView{
		ID:                  exit.ID,
		Name:                exit.Name,
		Kind:                exit.Kind,
		HostIface:           exit.HostIface,
		Enabled:             exit.Enabled,
		UDPEnabled:          exit.UDPEnabled,
		Weight:              exit.Weight,
		MTU:                 exit.MTU,
		Endpoint:            exit.Endpoint,
		HandshakeTimeoutSec: exit.HandshakeTimeoutSec,
		Mark:                exit.Mark,
		TableID:             exit.TableID,
		AssignedClients:     assigned,
		VethExists:          enrichment.veth.Exists,
		VethUp:              enrichment.veth.Up,
		VethCarrier:         enrichment.veth.Carrier,
	}
	if status, ok := enrichment.statusByID[exit.ID]; ok {
		carrier := status.Carrier
		view.Carrier = &carrier
		view.OperState = status.OperState
		view.EndpointObserved = status.Endpoint
		view.LastHandshakeAgeSec = status.LastHandshakeAgeSec
		view.HandshakeStatus = exitHandshakeStatus(exit.Kind, status)
	}
	if route, ok := enrichment.routeByID[exit.ID]; ok {
		view.TCPQualified = route.Qualified
		view.UDPQualified = route.UDPQualified
		if route.LatencyMS > 0 {
			latency := route.LatencyMS
			view.LatencyMS = &latency
		}
		if route.ThroughputMbps > 0 {
			throughput := route.ThroughputMbps
			view.ThroughputMbps = &throughput
		}
		if route.Score > 0 {
			score := route.Score
			view.Score = &score
		}
		if !route.LastProbeAt.IsZero() {
			lastProbe := route.LastProbeAt
			view.LastProbeAt = &lastProbe
		}
		view.Reason = route.Reason
	}
	return view
}

// exitHandshakeStatus maps the host status report onto a display token for the
// portal badge: down / pending / timeout / ok / none.
func exitHandshakeStatus(kind string, status exitplan.InterfaceStatus) string {
	if status.Carrier == 0 {
		return "down"
	}
	switch status.OperState {
	case "up", "unknown", "dormant":
	default:
		return "down"
	}
	switch kind {
	case exitplan.KindWireGuard, exitplan.KindAmneziaWG:
		timeout := status.HandshakeTimeoutSec
		if timeout == nil {
			fallback := exitplan.DefaultHandshakeTimeoutSec
			timeout = &fallback
		}
		if status.LastHandshakeAgeSec == nil {
			return "pending"
		}
		if *status.LastHandshakeAgeSec > *timeout {
			return "timeout"
		}
		return "ok"
	default:
		return "none"
	}
}
