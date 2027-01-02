package controller

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cybertanky-ya/hydrat/internal/exitplan"
	"github.com/cybertanky-ya/hydrat/internal/store"
)

func TestBuildPlanMapsRegistryRows(t *testing.T) {
	timeout := 180
	plan := BuildPlan([]store.Exit{
		{ID: 1, Name: "wg-home", Kind: exitplan.KindWireGuard, HostIface: "wg0", Enabled: true, HandshakeTimeoutSec: &timeout},
		{ID: 2, Name: "tun-office", Kind: exitplan.KindTun, HostIface: "tun0", Enabled: false},
	})
	if err := exitplan.ValidatePlan(plan); err != nil {
		t.Fatalf("ValidatePlan: %v", err)
	}
	if len(plan.Exits) != 2 {
		t.Fatalf("exits = %d, want 2", len(plan.Exits))
	}
	if plan.Exits[0].ID != 1 || plan.Exits[0].Kind != exitplan.KindWireGuard ||
		!plan.Exits[0].Enabled || plan.Exits[0].HandshakeTimeoutSec == nil || *plan.Exits[0].HandshakeTimeoutSec != 180 {
		t.Fatalf("unexpected first spec: %+v", plan.Exits[0])
	}
	if plan.Exits[1].Enabled || plan.Exits[1].HandshakeTimeoutSec != nil {
		t.Fatalf("disabled exit must stay in the plan with null timeout: %+v", plan.Exits[1])
	}
}

func TestExitPlanWriterSyncSemantics(t *testing.T) {
	dir := t.TempDir()
	exits := []store.Exit{
		{ID: 1, Name: "wg-home", Kind: exitplan.KindWireGuard, HostIface: "wg0", Enabled: true, Weight: 100},
	}
	writer := &ExitPlanWriter{
		Dir: dir,
		ListExits: func(context.Context) ([]store.Exit, error) {
			return exits, nil
		},
	}
	written, err := writer.Sync(context.Background())
	if err != nil {
		t.Fatalf("first Sync: %v", err)
	}
	if !written {
		t.Fatal("first Sync must write the plan")
	}
	plan, err := readPlanFile(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Generation != 1 {
		t.Fatalf("generation = %d, want 1", plan.Generation)
	}
	// An unchanged registry must not rewrite the plan.
	written, err = writer.Sync(context.Background())
	if err != nil {
		t.Fatalf("second Sync: %v", err)
	}
	if written {
		t.Fatal("unchanged registry must not rewrite the plan")
	}
	// A change bumps the generation exactly once.
	exits[0].Enabled = false
	written, err = writer.Sync(context.Background())
	if err != nil {
		t.Fatalf("third Sync: %v", err)
	}
	if !written {
		t.Fatal("changed registry must rewrite the plan")
	}
	plan, err = readPlanFile(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Generation != 2 {
		t.Fatalf("generation = %d, want 2", plan.Generation)
	}
	if plan.Exits[0].Enabled {
		t.Fatal("disabled exit must be published for host rule cleanup")
	}
}

func TestExitPlanWriterAdoptsExistingGeneration(t *testing.T) {
	dir := t.TempDir()
	base := exitplan.Plan{Generation: 7, Exits: []exitplan.ExitSpec{
		{ID: 1, Name: "old", Kind: exitplan.KindTun, HostIface: "tun0", Enabled: true},
	}}
	if err := exitplan.WritePlan(dir, base); err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	writer := &ExitPlanWriter{
		Dir: dir,
		ListExits: func(context.Context) ([]store.Exit, error) {
			return []store.Exit{
				{ID: 2, Name: "new", Kind: exitplan.KindTun, HostIface: "tun1", Enabled: true, Weight: 100},
			}, nil
		},
	}
	written, err := writer.Sync(context.Background())
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if !written {
		t.Fatal("changed registry must rewrite the plan")
	}
	plan, err := readPlanFile(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Generation != 8 {
		t.Fatalf("generation = %d, want 8 (adopted 7 + 1)", plan.Generation)
	}
}

func TestExitPlanWriterRequiresDirectory(t *testing.T) {
	writer := &ExitPlanWriter{}
	if _, err := writer.Sync(context.Background()); err == nil {
		t.Fatal("Sync without a directory must fail")
	}
}

func readPlanFile(t *testing.T, dir string) (exitplan.Plan, error) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		return exitplan.Plan{}, err
	}
	var plan exitplan.Plan
	if err := json.Unmarshal(data, &plan); err != nil {
		return exitplan.Plan{}, err
	}
	return plan, nil
}
