package engine

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/easytier/easytier/easytier-go/platform"
)

func TestEncodeEnvironmentUpdate(t *testing.T) {
	payload, err := encodeEnvironmentUpdate(platform.EnvironmentSnapshot{
		InterfaceIPv4s:    []netip.Addr{netip.MustParseAddr("10.250.99.10")},
		LocalIPs:          []netip.Addr{netip.MustParseAddr("10.250.99.10")},
		ProtectedTCPPorts: []uint16{11010},
	})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var decoded struct {
		Version     uint32 `json:"version"`
		Environment struct {
			InterfaceIPv4s    []string `json:"interface_ipv4s"`
			LocalIPs          []string `json:"local_ips"`
			ProtectedTCPPorts []uint16 `json:"protected_tcp_ports"`
		} `json:"environment"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded.Version != 1 || len(decoded.Environment.InterfaceIPv4s) != 1 ||
		decoded.Environment.InterfaceIPv4s[0] != "10.250.99.10" {
		t.Fatalf("unexpected payload: %s", payload)
	}
	if _, err := encodeEnvironmentUpdate(platform.EnvironmentSnapshot{
		LocalIPs: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")},
	}); err == nil {
		t.Fatal("accepted local IPv6 address with a zone")
	}
}
