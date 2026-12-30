package exitplan

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPlanJSONMatchesHostScriptSchema(t *testing.T) {
	timeout := 180
	plan := Plan{
		Generation: 7,
		Exits: []ExitSpec{
			{ID: 1, Name: "wg-home", Kind: KindWireGuard, HostIface: "wg0", Enabled: true, HandshakeTimeoutSec: &timeout},
			{ID: 2, Name: "tun-office", Kind: KindTun, HostIface: "tun0", Enabled: false, HandshakeTimeoutSec: nil},
		},
	}
	if err := ValidatePlan(plan); err != nil {
		t.Fatalf("ValidatePlan: %v", err)
	}
	data, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	text := string(data)
	for _, want := range []string{
		`"generation":7`,
		`"id":1`, `"name":"wg-home"`, `"kind":"wireguard"`,
		`"host_iface":"wg0"`, `"enabled":true`, `"handshake_timeout_sec":180`,
		`"id":2`, `"handshake_timeout_sec":null`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("plan JSON missing %s in %s", want, text)
		}
	}
}

func TestStatusJSONParsesHostScriptOutput(t *testing.T) {
	// Exact shape produced by scripts/hydrat-exit-router.sh for wg and tun.
	raw := `{
  "generation": 1,
  "generated_at": "2026-12-30T09:06:59+00:00",
  "exits": [
    {
      "id": 1,
      "name": "test-wg",
      "kind": "wireguard",
      "host_iface": "wg0",
      "enabled": true,
      "operstate": "unknown",
      "carrier": 1,
      "endpoint": "",
      "last_handshake_age_sec": null,
      "handshake_timeout_sec": 180
    },
    {
      "id": 2,
      "name": "tun0",
      "kind": "tun",
      "host_iface": "tun0",
      "enabled": true,
      "operstate": "unknown",
      "carrier": 1
    }
  ]
}`
	var report StatusReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := ValidateStatusReport(report); err != nil {
		t.Fatalf("ValidateStatusReport: %v", err)
	}
	if report.Generation != 1 || len(report.Exits) != 2 {
		t.Fatalf("report=%+v", report)
	}
	first := report.Exits[0]
	if first.OperState != "unknown" || first.Carrier != 1 {
		t.Fatalf("point-to-point unknown/carrier=1 must be accepted: %+v", first)
	}
	if first.LastHandshakeAgeSec != nil {
		t.Fatalf("nullable handshake age must decode as nil, got %v", *first.LastHandshakeAgeSec)
	}
	if first.HandshakeTimeoutSec == nil || *first.HandshakeTimeoutSec != 180 {
		t.Fatalf("handshake timeout=%v", first.HandshakeTimeoutSec)
	}
}

func TestWritePlanAtomicAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "exits")
	timeout := 180
	plan := Plan{Generation: 3, Exits: []ExitSpec{{
		ID: 1, Name: "wg", Kind: KindWireGuard, HostIface: "wg0",
		Enabled: true, HandshakeTimeoutSec: &timeout,
	}}}
	if err := WritePlan(dir, plan); err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
	path := filepath.Join(dir, "plan.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("mode=%o, want 0644", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", entry.Name())
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Plan
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode written plan: %v", err)
	}
	if decoded.Generation != 3 || len(decoded.Exits) != 1 || decoded.Exits[0].HostIface != "wg0" {
		t.Fatalf("decoded=%+v", decoded)
	}
}

func TestWritePlanRejectsInvalidPlanWithoutWriting(t *testing.T) {
	dir := t.TempDir()
	err := WritePlan(dir, Plan{Generation: 1, Exits: []ExitSpec{{
		ID: 1, Name: "bad", Kind: KindTun, HostIface: "bad iface!", Enabled: true,
	}}})
	if err == nil {
		t.Fatal("invalid plan must fail")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "plan.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("plan.json must not be written on validation error: %v", statErr)
	}
}

func TestReadStatusMissingStaleAndValid(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadStatus(dir, time.Minute); !errors.Is(err, ErrStatusMissing) {
		t.Fatalf("missing status err=%v, want ErrStatusMissing", err)
	}
	raw := `{
	  "generation": 0,
	  "generated_at": "2026-12-30T09:06:59+00:00",
	  "exits": []
	}`
	path := filepath.Join(dir, "status.json")
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStatus(dir, time.Minute); err != nil {
		t.Fatalf("valid status: %v", err)
	}
	old := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStatus(dir, time.Minute); !errors.Is(err, ErrStatusStale) {
		t.Fatalf("stale status err=%v, want ErrStatusStale", err)
	}
	if report, err := ReadStatus(dir, 0); err != nil || report.Generation != 0 {
		t.Fatalf("maxAge=0 should skip staleness check: report=%+v err=%v", report, err)
	}
}

func TestReadInventory(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadInventory(dir); !errors.Is(err, ErrInventoryMissing) {
		t.Fatalf("missing inventory err=%v", err)
	}
	raw := `{"generated_at":"2026-12-30T09:06:59+00:00","host_interfaces":["ens3","wg0"]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := ReadInventory(dir)
	if err != nil {
		t.Fatalf("ReadInventory: %v", err)
	}
	if len(inv.HostInterfaces) != 2 || inv.HostInterfaces[0] != "ens3" || inv.HostInterfaces[1] != "wg0" {
		t.Fatalf("inventory=%+v", inv)
	}
}

func TestAllocateExitIDAndMarkTableCalculation(t *testing.T) {
	id, err := AllocateExitID(nil)
	if err != nil || id != 1 {
		t.Fatalf("empty allocation id=%d err=%v", id, err)
	}
	id, err = AllocateExitID([]int{1, 2, 4})
	if err != nil || id != 3 {
		t.Fatalf("gap allocation id=%d err=%v", id, err)
	}
	all := make([]int, 0, MaxExitID)
	for i := MinExitID; i <= MaxExitID; i++ {
		all = append(all, i)
	}
	if _, err := AllocateExitID(all); err == nil {
		t.Fatal("exhausted id space must fail")
	}
	mark, err := MarkForID(42)
	if err != nil || mark != MarkBase|42 {
		t.Fatalf("mark=%#x err=%v", mark, err)
	}
	table, err := TableForID(42)
	if err != nil || table != HostTableBase+42 {
		t.Fatalf("table=%d err=%v", table, err)
	}
	if _, err := MarkForID(0); err == nil {
		t.Fatal("id 0 must fail")
	}
	if _, err := TableForID(1000); err == nil {
		t.Fatal("id 1000 must fail")
	}
}
