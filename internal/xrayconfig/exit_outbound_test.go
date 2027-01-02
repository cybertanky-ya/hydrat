package xrayconfig

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cybertanky-ya/hydrat/internal/exitplan"
)

func TestInterfaceExitOutboundJSON(t *testing.T) {
	outbound, err := InterfaceExitOutbound(42, "exit-iface-42")
	if err != nil {
		t.Fatalf("InterfaceExitOutbound: %v", err)
	}
	data, err := json.Marshal(outbound)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	text := string(data)
	wantMark := exitplan.MarkBase | 42
	want := `"mark":` + itoa(wantMark)
	for _, expected := range []string{
		`"tag":"exit-iface-42"`,
		`"protocol":"freedom"`,
		`"domainStrategy":"UseIPv4"`,
		`"streamSettings":{"sockopt":{` + want + `}}`,
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing %s in %s", expected, text)
		}
	}
	if strings.Contains(text, "interface") {
		t.Fatalf("sockopt.interface is forbidden: %s", text)
	}

	var decoded struct {
		StreamSettings struct {
			SockOpt map[string]any `json:"sockopt"`
		} `json:"streamSettings"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.StreamSettings.SockOpt) != 1 {
		t.Fatalf("sockopt must contain only mark: %+v", decoded.StreamSettings.SockOpt)
	}
}

func TestInterfaceExitOutboundBounds(t *testing.T) {
	for _, id := range []int{exitplan.MinExitID, exitplan.MaxExitID} {
		if _, err := InterfaceExitOutbound(id, "tag"); err != nil {
			t.Fatalf("id %d must be accepted: %v", id, err)
		}
	}
	for _, id := range []int{0, -1, exitplan.MaxExitID + 1} {
		if _, err := InterfaceExitOutbound(id, "tag"); err == nil {
			t.Fatalf("id %d must be rejected", id)
		}
	}
}

func itoa(v int) string {
	data, _ := json.Marshal(v)
	return string(data)
}
