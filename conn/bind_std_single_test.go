//go:build !linux || android

/* SPDX-License-Identifier: MIT */

package conn

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestStdNetBindSingleDatagrams(t *testing.T) {
	for _, tc := range []struct {
		network, local, dest string
	}{
		{"udp4", "127.0.0.1", "127.0.0.1"},
		{"udp4", "127.0.0.1", "::ffff:127.0.0.1"},
		{"udp6", "::1", "::1"},
	} {
		t.Run(tc.dest, func(t *testing.T) {
			c, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: net.ParseIP(tc.local)})
			if err != nil {
				if tc.network == "udp6" {
					t.Skipf("IPv6 unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			bind := NewStdNetBind().(*StdNetBind)
			sock := bind.newSocket(c)
			if tc.network == "udp4" {
				bind.v4 = []*stdNetSocket{sock}
			} else {
				bind.v6 = []*stdNetSocket{sock}
			}
			if bind.BatchSize() != 1 || sock.rxOffload || sock.txOffload.Load() {
				t.Fatal("expected single-datagram socket without offload")
			}
			port := uint16(c.LocalAddr().(*net.UDPAddr).Port)
			ep := &StdNetEndpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr(tc.dest), port)}
			// Even if a caller passes multiple buffers, every payload needs its own UDP boundary.
			if err := bind.SendTo(0, [][]byte{[]byte("xxfirst"), []byte("xxsecond")}, ep, 2); err != nil {
				t.Fatal(err)
			}
			slab := make([]byte, 64)
			packets := []ReceivedPacket{{Offset: 7, Size: 10}}
			wantAddr := netip.AddrPortFrom(netip.MustParseAddr(tc.local), port)
			for _, want := range []string{"first", "second"} {
				if n, err := sock.receiveIP(slab, packets); n != 1 || err != nil {
					t.Fatalf("receive = %d, %v", n, err)
				}
				packet := packets[0]
				if packet.Offset != 0 || string(packet.Bytes(slab)) != want || packet.Endpoint.(*StdNetEndpoint).AddrPort != wantAddr {
					t.Fatalf("received %+v, %q; want %v, %q", packet, packet.Bytes(slab), wantAddr, want)
				}
			}
			if err := bind.Send([][]byte{[]byte("one")}, ep, 0); err != nil {
				t.Fatal(err)
			}
			if n, err := sock.receiveIP(slab, nil); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
				t.Fatalf("short descriptor slice = %d, %v", n, err)
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			if err := bind.Send([][]byte{[]byte("closed")}, ep, 0); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("send after close = %v", err)
			}
		})
	}
}
