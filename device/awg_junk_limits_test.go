package device

import (
	"strings"
	"testing"
)

func TestAWGJunkUnsafeLimitsRejectedAtomically(t *testing.T) {
	for _, tc := range []struct {
		name, min, max, count, want string
	}{
		{"full-uint32-range", "0", "4294967295", "1", "jmax"},
		{"uint32-fixed-size", "4294967295", "4294967295", "1", "jmax"},
		{"oversized-packet", "0", "65536", "1", "jmax"},
		{"too-many-empty-packets", "0", "0", "4097", "jc"},
		{"uint32-packet-count", "0", "0", "4294967295", "jc"},
		{"oversized-batch", "0", "32768", "2049", "junk per handshake"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := newAWGUnitTestDevice(t)
			if err := dev.IpcSet(uapiCfg("jmin", "50", "jmax", "100", "jc", "2")); err != nil {
				t.Fatal(err)
			}
			previous := dev.getAWGConfig()
			err := dev.IpcSet(uapiCfg("jmin", tc.min, "jmax", tc.max, "jc", tc.count))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("unsafe junk configuration error = %v, want %q", err, tc.want)
			}
			if dev.getAWGConfig() != previous {
				t.Error("invalid junk configuration replaced the active AWG snapshot")
			}
		})
	}
}

func TestAWGJunkValidLimitBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, min, max, count string
	}{
		{"disabled", "0", "0", "0"},
		{"above-normal-mtu", "2000", "4000", "2"},
		{"max-packet-size", "65535", "65535", "1"},
		{"max-packet-count", "0", "1", "4096"},
		{"max-batch-bytes", "0", "32768", "2048"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := newAWGUnitTestDevice(t)
			if err := dev.IpcSet(uapiCfg("jmin", tc.min, "jmax", tc.max, "jc", tc.count)); err != nil {
				t.Fatalf("valid junk configuration: %v", err)
			}
		})
	}
}

func TestAWGJunkAboveMTUHandshake(t *testing.T) {
	pair := genAWGTestPair(t, false, false, "jmin", "2000", "jmax", "4000", "jc", "2")
	pair.Send(t, Ping, nil)
	pair.Send(t, Pong, nil)
}
