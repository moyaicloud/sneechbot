package app

import (
	"net/netip"
	"testing"
)

func TestOwnAddrsSkipsLoopbackAndLinkLocal(t *testing.T) {
	for _, s := range OwnAddrs() {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("not an address: %q", s)
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			t.Errorf("OwnAddrs returned %s", s)
		}
	}
}
