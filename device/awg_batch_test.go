package device

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/LiuTangLei/wireguard-go/conn"
)

type handshakeBatchBind struct {
	cookieTestBind
	limit   int
	calls   []int
	lengths []int
	fail    int
}

func (b *handshakeBatchBind) BatchSize() int { return b.limit }

func (b *handshakeBatchBind) Send(bufs [][]byte, _ conn.Endpoint, offset int) error {
	b.calls = append(b.calls, len(bufs))
	for _, buf := range bufs {
		b.lengths = append(b.lengths, len(buf)-offset)
	}
	if b.fail == len(b.calls) {
		return b.sendErr
	}
	return nil
}

func TestAWGHandshakeBatch(t *testing.T) {
	for _, tc := range []struct {
		limit, count, fail int
		want               []int
	}{
		{1, 4, 0, []int{1, 1, 1, 1, 1, 1}},
		{128, 126, 0, []int{128}},
		{128, 127, 0, []int{128, 1}},
		{2, 5, 2, []int{2, 2}},
	} {
		t.Run(fmt.Sprintf("limit%d-count%d", tc.limit, tc.count), func(t *testing.T) {
			bind := &handshakeBatchBind{limit: tc.limit, fail: tc.fail}
			bind.sendErr = errors.New("send failed")
			dev := newAWGUnitTestDeviceWithBind(t, bind)
			if err := dev.IpcSet(uapiCfg("i1", "<b 0x0102>", "jmin", "64", "jmax", "64", "jc", fmt.Sprint(tc.count))); err != nil {
				t.Fatal(err)
			}
			sk, err := newPrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			peer, err := dev.NewPeer(sk.publicKey())
			if err != nil {
				t.Fatal(err)
			}
			peer.endpoint.Lock()
			peer.endpoint.val = cookieTestEndpoint{}
			peer.endpoint.Unlock()
			peer.Start()
			err = peer.SendHandshakeInitiation(false)
			if tc.fail > 0 && !errors.Is(err, bind.sendErr) || tc.fail == 0 && err != nil {
				t.Fatalf("send error: %v", err)
			}
			if !slices.Equal(bind.calls, tc.want) {
				t.Fatalf("sent batches %v, want %v", bind.calls, tc.want)
			}
			var sent int
			for i, n := range bind.lengths {
				want := 64
				if i == 0 {
					want = 2
				} else if i == tc.count+1 {
					want = MessageInitiationSize
				}
				if n != want {
					t.Fatalf("buffer %d length %d, want %d", i, n, want)
				}
				if tc.fail == 0 || i < (tc.fail-1)*tc.limit {
					sent += n + MessageEncapsulatingTransportSize
				}
			}
			if peer.txBytes.Load() != uint64(sent) {
				t.Fatalf("tx=%d, want %d", peer.txBytes.Load(), sent)
			}
		})
	}
}
