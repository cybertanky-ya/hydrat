package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/cybertanky-ya/hydrat/internal/exitplan"
	"github.com/cybertanky-ya/hydrat/internal/secretbox"
)

func newExitTestStore(t *testing.T) *Store {
	t.Helper()
	box, err := secretbox.New(make([]byte, secretbox.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	database, err := Open(filepath.Join(t.TempDir(), "state.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func TestExitCRUDAndIDAllocation(t *testing.T) {
	ctx := context.Background()
	database := newExitTestStore(t)

	if id, err := database.AllocateFreeExitID(ctx); err != nil || id != 1 {
		t.Fatalf("initial allocation id=%d err=%v", id, err)
	}
	timeout := 180
	if err := database.CreateExit(ctx, Exit{
		ID: 1, Name: "wg-home", Kind: exitplan.KindWireGuard,
		HostIface: "wg0", Enabled: true, UDPEnabled: true,
		HandshakeTimeoutSec: &timeout,
	}); err != nil {
		t.Fatalf("CreateExit: %v", err)
	}
	if err := database.CreateExit(ctx, Exit{
		ID: 3, Name: "tun-office", Kind: exitplan.KindTun,
		HostIface: "tun0", Enabled: false, UDPEnabled: true,
	}); err != nil {
		t.Fatalf("CreateExit 3: %v", err)
	}

	got, err := database.GetExit(ctx, 1)
	if err != nil {
		t.Fatalf("GetExit: %v", err)
	}
	wantMark, _ := exitplan.MarkForID(1)
	wantTable, _ := exitplan.TableForID(1)
	if got.Mark != wantMark || got.TableID != wantTable {
		t.Fatalf("mark/table=%d/%d want %d/%d", got.Mark, got.TableID, wantMark, wantTable)
	}
	if got.Weight != exitplan.DefaultWeight || !got.UDPEnabled || !got.Enabled {
		t.Fatalf("defaults not applied: %+v", got)
	}
	if got.CreatedAt == 0 || got.UpdatedAt == 0 {
		t.Fatalf("timestamps missing: %+v", got)
	}
	if _, err := database.GetExit(ctx, 2); !errors.Is(err, ErrExitNotFound) {
		t.Fatalf("missing exit err=%v", err)
	}

	exits, err := database.ListExits(ctx)
	if err != nil || len(exits) != 2 || exits[0].ID != 1 || exits[1].ID != 3 {
		t.Fatalf("ListExits=%+v err=%v", exits, err)
	}
	if id, err := database.AllocateFreeExitID(ctx); err != nil || id != 2 {
		t.Fatalf("allocation with gap id=%d err=%v", id, err)
	}

	newName := "wg-home-renamed"
	enabled := false
	weight := 250
	if err := database.UpdateExit(ctx, 1, ExitPatch{
		Name: &newName, Enabled: &enabled, Weight: &weight,
	}); err != nil {
		t.Fatalf("UpdateExit: %v", err)
	}
	updated, err := database.GetExit(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != newName || updated.Enabled || updated.Weight != 250 {
		t.Fatalf("updated=%+v", updated)
	}
	if err := database.UpdateExit(ctx, 99, ExitPatch{Name: &newName}); !errors.Is(err, ErrExitNotFound) {
		t.Fatalf("update missing exit err=%v", err)
	}

	if err := database.DeleteExit(ctx, 3); err != nil {
		t.Fatalf("DeleteExit: %v", err)
	}
	if _, err := database.GetExit(ctx, 3); !errors.Is(err, ErrExitNotFound) {
		t.Fatalf("deleted exit still present: %v", err)
	}
	if err := database.DeleteExit(ctx, 3); !errors.Is(err, ErrExitNotFound) {
		t.Fatalf("second delete err=%v", err)
	}
}

func TestExitValidationRejectsInvalidFields(t *testing.T) {
	ctx := context.Background()
	database := newExitTestStore(t)

	cases := map[string]Exit{
		"id_out_of_range": {ID: 1000, Name: "x", Kind: exitplan.KindTun, HostIface: "tun0", UDPEnabled: true, Weight: 100},
		"empty_name":      {ID: 1, Name: "", Kind: exitplan.KindTun, HostIface: "tun0", UDPEnabled: true, Weight: 100},
		"bad_kind":        {ID: 1, Name: "x", Kind: "ovpn", HostIface: "tun0", UDPEnabled: true, Weight: 100},
		"bad_iface":       {ID: 1, Name: "x", Kind: exitplan.KindTun, HostIface: "tun 0", UDPEnabled: true, Weight: 100},
		"long_iface":      {ID: 1, Name: "x", Kind: exitplan.KindTun, HostIface: "abcdefghijklmnop", UDPEnabled: true, Weight: 100},
		"negative_weight": {ID: 1, Name: "x", Kind: exitplan.KindTun, HostIface: "tun0", UDPEnabled: true, Weight: -1},
	}
	for name, exit := range cases {
		t.Run(name, func(t *testing.T) {
			if err := database.CreateExit(ctx, exit); err == nil {
				t.Fatalf("CreateExit accepted invalid exit: %+v", exit)
			}
		})
	}
}
