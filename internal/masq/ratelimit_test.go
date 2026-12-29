package masq

import (
	"net"
	"testing"
)

func TestHandshakeLimiterBurstAndIsolation(t *testing.T) {
	l := newHandshakeLimiter(RateLimitConfig{Rate: 1, Burst: 2})
	a := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
	b := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 1234}

	for i := range 2 {
		if l.RequireValidation(a) {
			t.Fatalf("attempt %d from a unexpectedly required validation", i)
		}
	}
	if !l.RequireValidation(a) {
		t.Fatal("attempt beyond burst from a did not require validation")
	}
	if l.RequireValidation(b) {
		t.Fatal("first attempt from b was affected by a")
	}
}

func TestHandshakeLimiterBoundedTableAndUnknownAddr(t *testing.T) {
	l := newHandshakeLimiter(RateLimitConfig{Rate: 1000, Burst: 1000})
	if !l.RequireValidation(&net.UnixAddr{Name: "/tmp/sock", Net: "unix"}) {
		t.Fatal("unknown addr type should fail closed and require validation")
	}
	for i := range maxLimiterEntries + 100 {
		addr := &net.UDPAddr{
			IP:   net.IP{10, byte(i >> 16), byte(i >> 8), byte(i)},
			Port: 1,
		}
		_ = l.RequireValidation(addr)
	}
	if len(l.entries) > maxLimiterEntries {
		t.Fatalf("limiter table grew beyond %d: %d", maxLimiterEntries, len(l.entries))
	}
}
