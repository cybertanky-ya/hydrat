package health

import "testing"

func TestEvaluateInterfaceExit(t *testing.T) {
	metrics := Metrics{
		SuccessRatio: 1, PacketDropRatio: 0, Latency: 100_000_000,
		ThroughputMbps: 25, ChatGPTWeb: true, OpenAI401: true,
		TelegramWeb: true, TelegramMTProto: true, YouTubeWeb: true,
		InstagramWeb: true, UDP: true,
	}
	evaluation := Evaluate(metrics, ProtocolInterface)
	if !evaluation.TCPQualified || !evaluation.UDPQualified {
		t.Fatalf("healthy iface exit must qualify for TCP and UDP: %+v", evaluation)
	}
	// The VLESS subscription score gate must not apply to interface exits.
	metrics.SuccessRatio = 0.4
	metrics.PacketDropRatio = 0.3
	metrics.Latency = 1500_000_000
	metrics.ThroughputMbps = 1
	if Evaluate(metrics, ProtocolInterface).TCPQualified != true {
		t.Fatal("low-score iface exit must still qualify on gates alone")
	}
	if Evaluate(metrics, ProtocolVLESS).TCPQualified {
		t.Fatal("the same metrics must fail the VLESS score gate")
	}
	// UDP qualification requires the QUIC check to succeed.
	metrics.UDP = false
	if Evaluate(metrics, ProtocolInterface).UDPQualified {
		t.Fatal("iface exit without UDP check must not qualify for UDP")
	}
	// A mandatory gate failure rules out both transports.
	metrics.YouTubeWeb = false
	evaluation = Evaluate(metrics, ProtocolInterface)
	if evaluation.TCPQualified || evaluation.UDPQualified {
		t.Fatalf("gate failure must disqualify: %+v", evaluation)
	}
	if QualificationFailureCode(metrics, evaluation) != "youtube_web_failed" {
		t.Fatalf("failure code = %q", QualificationFailureCode(metrics, evaluation))
	}
}
