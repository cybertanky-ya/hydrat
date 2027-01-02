package controller

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cybertanky-ya/hydrat/internal/agentapi"
	"github.com/cybertanky-ya/hydrat/internal/exitplan"
	"github.com/cybertanky-ya/hydrat/internal/sources"
	"github.com/cybertanky-ya/hydrat/internal/store"
)

const (
	defaultExitPollInterval     = 10 * time.Second
	defaultExitStaleThreshold   = 3 * defaultExitPollInterval
	defaultExitProbeTimeout     = 25 * time.Second
	defaultExitHardFailDeadline = 10 * time.Second
)

// ExitCandidateID is the synthetic scheduler/candidate identity of a
// host-managed interface exit. Exits never live in the candidates table.
func ExitCandidateID(id int) string { return "exit-" + strconv.Itoa(id) }

// ExitIDFromCandidateID parses a synthetic interface-exit candidate ID.
func ExitIDFromCandidateID(candidateID string) (int, bool) {
	id, err := strconv.Atoi(trimExitCandidatePrefix(candidateID))
	if err != nil || !exitplan.ValidExitID(id) {
		return 0, false
	}
	return id, true
}

func trimExitCandidatePrefix(candidateID string) string {
	const prefix = "exit-"
	if len(candidateID) <= len(prefix) || candidateID[:len(prefix)] != prefix {
		return candidateID
	}
	return candidateID[len(prefix):]
}

// ExitRouteState is one interface exit as observed by the exit monitor. The
// engine renders it into a scheduler candidate and a dataplane outbound.
type ExitRouteState struct {
	ID             int
	Name           string
	Kind           string
	HostIface      string
	Endpoint       string
	UDPEnabled     bool
	Weight         int
	Qualified      bool
	UDPQualified   bool
	Score          float64
	LatencyMS      float64
	ThroughputMbps float64
	FailureDomain  string
	Reason         string
	UpdatedAt      time.Time
	// LastProbeAt records the most recent full-probe attempt; link-only
	// states keep it zero so the UI does not claim a check that never ran.
	LastProbeAt time.Time
}

// ExitRouteProvider exposes interface-exit route states to the engine.
type ExitRouteProvider interface {
	ExitRoutes() []ExitRouteState
}

// ExitVerdict is the link-level evaluation of one status.json entry.
type ExitVerdict struct {
	LinkOK      bool
	HardFailure bool
	Reason      string
}

// EvaluateExitStatus applies the host-script status contract:
//   - carrier 0 or a down operstate is an immediate hard failure (fail-closed:
//     host tables contain a blackhole route, so traffic must never leak direct);
//   - wireguard/amneziawg handshake age above the configured timeout is a hard
//     failure; a never-handshaked exit is merely pending (cold start), not fatal;
//   - tun interfaces without handshakes qualify on operstate/carrier alone;
//     end-to-end availability is controlled by fast/full probes.
func EvaluateExitStatus(exit exitplan.InterfaceStatus) ExitVerdict {
	if exit.Carrier == 0 {
		return ExitVerdict{HardFailure: true, Reason: "carrier_down"}
	}
	switch exit.OperState {
	case "up", "unknown", "dormant":
	default:
		return ExitVerdict{HardFailure: true, Reason: "link_down:" + exit.OperState}
	}
	switch exit.Kind {
	case exitplan.KindWireGuard, exitplan.KindAmneziaWG:
		timeout := exit.HandshakeTimeoutSec
		if timeout == nil {
			fallback := exitplan.DefaultHandshakeTimeoutSec
			timeout = &fallback
		}
		if exit.LastHandshakeAgeSec == nil {
			return ExitVerdict{Reason: "handshake_pending"}
		}
		if *exit.LastHandshakeAgeSec > *timeout {
			return ExitVerdict{HardFailure: true, Reason: "handshake_timeout"}
		}
	}
	return ExitVerdict{LinkOK: true}
}

// ExitMonitor polls data/exits/status.json, evaluates link health, runs full
// probes through the agent for qualified link states and publishes emergency
// hard-failure events for failover. It also exposes the observed route states
// consumed by the engine when rendering interface-exit candidates.
type ExitMonitor struct {
	Dir              string
	Interval         time.Duration
	StaleThreshold   time.Duration
	ProbeTimeout     time.Duration
	ListExits        func(context.Context) ([]store.Exit, error)
	ProbeFull        func(context.Context, agentapi.ProbeRequest) (agentapi.ProbeResponse, error)
	HardFailures     *HardFailureMailbox
	HardFailDeadline time.Duration
	Clock            func() time.Time

	mu         sync.Mutex
	states     map[int]ExitRouteState
	probed     map[int]bool
	hardFailed map[int]string
}

func (monitor *ExitMonitor) pollInterval() time.Duration {
	if monitor.Interval > 0 {
		return monitor.Interval
	}
	return defaultExitPollInterval
}

func (monitor *ExitMonitor) staleThreshold() time.Duration {
	if monitor.StaleThreshold > 0 {
		return monitor.StaleThreshold
	}
	return defaultExitStaleThreshold
}

func (monitor *ExitMonitor) probeTimeout() time.Duration {
	if monitor.ProbeTimeout > 0 {
		return monitor.ProbeTimeout
	}
	return defaultExitProbeTimeout
}

func (monitor *ExitMonitor) hardFailDeadline() time.Duration {
	if monitor.HardFailDeadline > 0 {
		return monitor.HardFailDeadline
	}
	return defaultExitHardFailDeadline
}

func (monitor *ExitMonitor) now() time.Time {
	if monitor.Clock != nil {
		return monitor.Clock()
	}
	return time.Now()
}

// Run polls status.json until the context is canceled.
func (monitor *ExitMonitor) Run(ctx context.Context) error {
	if monitor.Dir == "" {
		return errors.New("exit monitor requires a status directory")
	}
	ticker := time.NewTicker(monitor.pollInterval())
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := monitor.Inspect(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("exit monitor: %v", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Inspect performs one polling pass: status evaluation, hard-failure
// publication and full probes for link-healthy exits.
func (monitor *ExitMonitor) Inspect(ctx context.Context) error {
	if monitor.Dir == "" {
		return errors.New("exit monitor requires a status directory")
	}
	now := monitor.now()
	var exits []store.Exit
	if monitor.ListExits != nil {
		var err error
		exits, err = monitor.ListExits(ctx)
		if err != nil {
			return fmt.Errorf("list exits: %w", err)
		}
	}
	report, err := exitplan.ReadStatus(monitor.Dir, monitor.staleThreshold())
	if err != nil {
		// A missing or stale report says nothing about individual exits: never
		// turn it into hard-failure evidence, only retract qualification.
		reason := "status_unavailable"
		if errors.Is(err, exitplan.ErrStatusMissing) {
			reason = "status_missing"
		} else if errors.Is(err, exitplan.ErrStatusStale) {
			reason = "status_stale"
		}
		log.Printf("exit monitor: %v", err)
		monitor.retractAll(now, reason)
		return nil
	}
	byID := make(map[int]exitplan.InterfaceStatus, len(report.Exits))
	for _, status := range report.Exits {
		byID[status.ID] = status
	}
	seen := make(map[int]struct{}, len(exits))
	for _, exit := range exits {
		seen[exit.ID] = struct{}{}
		if !exit.Enabled {
			monitor.forget(exit.ID)
			continue
		}
		status, exists := byID[exit.ID]
		if !exists {
			monitor.record(now, exit, ExitRouteState{
				Reason:        "exit_not_in_status",
				FailureDomain: exitFailureDomain(exit, exitplan.InterfaceStatus{HostIface: exit.HostIface}),
				UpdatedAt:     now,
			})
			continue
		}
		verdict := EvaluateExitStatus(status)
		if verdict.HardFailure {
			monitor.publishHardFailure(exit, verdict, now)
			monitor.record(now, exit, ExitRouteState{
				Reason:        verdict.Reason,
				FailureDomain: exitFailureDomain(exit, status),
				UpdatedAt:     now,
			})
			continue
		}
		if !verdict.LinkOK {
			monitor.record(now, exit, ExitRouteState{
				Reason:        verdict.Reason,
				FailureDomain: exitFailureDomain(exit, status),
				UpdatedAt:     now,
			})
			continue
		}
		monitor.probeExit(ctx, now, exit, status)
	}
	monitor.forgetMissing(seen)
	return nil
}

func (monitor *ExitMonitor) probeExit(
	ctx context.Context,
	now time.Time,
	exit store.Exit,
	status exitplan.InterfaceStatus,
) {
	state := ExitRouteState{
		FailureDomain: exitFailureDomain(exit, status),
		UpdatedAt:     now,
	}
	if monitor.ProbeFull == nil {
		// Without an agent the link state alone cannot prove end-to-end
		// availability; keep the exit unqualified.
		state.Reason = "probe_unavailable"
		monitor.record(now, exit, state)
		return
	}
	state.LastProbeAt = now
	monitor.mu.Lock()
	if monitor.probed == nil {
		monitor.probed = make(map[int]bool)
	}
	coldHandshake := !monitor.probed[exit.ID] &&
		(exit.Kind == exitplan.KindWireGuard || exit.Kind == exitplan.KindAmneziaWG)
	monitor.probed[exit.ID] = true
	monitor.mu.Unlock()
	probeCtx, cancel := context.WithTimeout(ctx, monitor.probeTimeout())
	defer cancel()
	request := agentapi.ProbeRequest{
		CandidateID:   ExitCandidateID(exit.ID),
		Kind:          sources.KindInterface,
		Payload:       strconv.Itoa(exit.ID),
		ExitID:        exit.ID,
		ColdHandshake: coldHandshake,
	}
	response, err := monitor.ProbeFull(probeCtx, request)
	if err != nil {
		previous := monitor.previousQualified(exit.ID)
		state.Qualified = previous
		state.UDPQualified = previous && exit.UDPEnabled
		state.Reason = "probe_transport"
		monitor.record(now, exit, state)
		return
	}
	if response.FailureClass == agentapi.FailureInfrastructure {
		// Infrastructure conditions (veth down, runtime recycling) must not
		// demote an otherwise qualified exit.
		previous := monitor.previousQualified(exit.ID)
		state.Qualified = previous
		state.UDPQualified = previous && exit.UDPEnabled
		state.Reason = "probe_infrastructure:" + response.ErrorCode
		monitor.record(now, exit, state)
		return
	}
	state.Qualified = response.Success
	state.UDPQualified = response.Success && response.Evaluation.UDPQualified && exit.UDPEnabled
	state.Score = response.Evaluation.Score
	state.LatencyMS = float64(response.Metrics.Latency) / float64(time.Millisecond)
	state.ThroughputMbps = response.Metrics.ThroughputMbps
	if !response.Success && response.ErrorCode != "" {
		state.Reason = response.ErrorCode
	}
	monitor.record(now, exit, state)
}

func (monitor *ExitMonitor) previousQualified(exitID int) bool {
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	state, exists := monitor.states[exitID]
	return exists && state.Qualified
}

func (monitor *ExitMonitor) publishHardFailure(
	exit store.Exit,
	verdict ExitVerdict,
	now time.Time,
) {
	monitor.mu.Lock()
	if monitor.hardFailed == nil {
		monitor.hardFailed = make(map[int]string)
	}
	previous, exists := monitor.hardFailed[exit.ID]
	if exists && previous == verdict.Reason {
		monitor.mu.Unlock()
		return
	}
	monitor.hardFailed[exit.ID] = verdict.Reason
	mailbox := monitor.HardFailures
	monitor.mu.Unlock()
	if mailbox == nil {
		return
	}
	event, err := NewHardFailureEvent(
		ExitCandidateID(exit.ID), now, now, monitor.hardFailDeadline(),
	)
	if err != nil {
		return
	}
	mailbox.Publish(event)
}

func (monitor *ExitMonitor) record(now time.Time, exit store.Exit, state ExitRouteState) {
	state.ID = exit.ID
	state.Name = exit.Name
	state.Kind = exit.Kind
	state.HostIface = exit.HostIface
	state.Endpoint = exit.Endpoint
	state.UDPEnabled = exit.UDPEnabled
	state.Weight = exit.Weight
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	if monitor.states == nil {
		monitor.states = make(map[int]ExitRouteState)
	}
	if state.Qualified {
		delete(monitor.hardFailed, exit.ID)
	}
	monitor.states[exit.ID] = state
}

func (monitor *ExitMonitor) forget(exitID int) {
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	delete(monitor.states, exitID)
	delete(monitor.probed, exitID)
	delete(monitor.hardFailed, exitID)
}

func (monitor *ExitMonitor) forgetMissing(seen map[int]struct{}) {
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	for exitID := range monitor.states {
		if _, exists := seen[exitID]; !exists {
			delete(monitor.states, exitID)
			delete(monitor.probed, exitID)
			delete(monitor.hardFailed, exitID)
		}
	}
}

func (monitor *ExitMonitor) retractAll(now time.Time, reason string) {
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	for exitID, state := range monitor.states {
		state.Qualified = false
		state.UDPQualified = false
		state.Reason = reason
		state.UpdatedAt = now
		monitor.states[exitID] = state
	}
}

// ExitRoutes returns a deterministic snapshot of observed exit route states.
func (monitor *ExitMonitor) ExitRoutes() []ExitRouteState {
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	result := make([]ExitRouteState, 0, len(monitor.states))
	for _, state := range monitor.states {
		result = append(result, state)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

// ProbeNow runs an immediate full probe for one exit and records the observed
// state, bypassing the poll interval. The cold-handshake hint is reset so a
// newly enabled wireguard/amneziawg exit receives the agent's one-shot
// cold-handshake retry on this operator-triggered check. The latest status
// report entry is used for the failure domain; a missing report does not stop
// the probe (the agent fails closed on an unusable veth).
func (monitor *ExitMonitor) ProbeNow(ctx context.Context, exit store.Exit) (ExitRouteState, error) {
	if monitor.ProbeFull == nil {
		return ExitRouteState{}, errors.New("probe agent is unavailable")
	}
	var status exitplan.InterfaceStatus
	if report, err := exitplan.ReadStatus(monitor.Dir, monitor.staleThreshold()); err == nil {
		for _, entry := range report.Exits {
			if entry.ID == exit.ID {
				status = entry
				break
			}
		}
	}
	monitor.mu.Lock()
	if monitor.probed == nil {
		monitor.probed = make(map[int]bool)
	}
	delete(monitor.probed, exit.ID)
	monitor.mu.Unlock()
	now := monitor.now()
	monitor.probeExit(ctx, now, exit, status)
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	state, exists := monitor.states[exit.ID]
	if !exists {
		return ExitRouteState{}, errors.New("exit probe did not record a state")
	}
	return state, nil
}

// exitFailureDomain resolves the failure domain of an exit: the manually
// configured endpoint wins, then the observed status endpoint, and finally the
// interface name (tun exits without a discoverable endpoint).
func exitFailureDomain(exit store.Exit, status exitplan.InterfaceStatus) string {
	if domain := strings.TrimSpace(exit.Endpoint); domain != "" {
		return domain
	}
	if domain := strings.TrimSpace(status.Endpoint); domain != "" {
		return domain
	}
	iface := strings.TrimSpace(status.HostIface)
	if iface == "" {
		iface = strings.TrimSpace(exit.HostIface)
	}
	if iface == "" {
		return "iface:" + ExitCandidateID(exit.ID)
	}
	return "iface:" + iface
}
