package device

import "testing"

func TestUintRangeFullWidthDoesNotCollapse(t *testing.T) {
	var r UintRange
	if err := r.FromString("0-4294967295"); err != nil {
		t.Fatal(err)
	}
	first := r.PickOne()
	for i := 0; i < 128; i++ {
		if r.PickOne() != first {
			return
		}
	}
	t.Fatalf("full uint32 range returned the same value %d in every sample", first)
}

func TestUintRangeUpperBoundary(t *testing.T) {
	for _, bounds := range []struct{ lo, hi uint32 }{
		{0, 0}, {0xffffffff, 0xffffffff}, {0xfffffffe, 0xffffffff}, {0, 0xfffffffe},
	} {
		r := newUintRange(bounds.lo, bounds.hi)
		for i := 0; i < 128; i++ {
			if v := r.PickOne(); v < bounds.lo || v > bounds.hi {
				t.Fatalf("PickOne = %d outside [%d,%d]", v, bounds.lo, bounds.hi)
			}
		}
	}
}

func TestContentPaddingUpperBoundary(t *testing.T) {
	device := new(Device)
	device.contentPaddingAddition.Store(newUintRange(0xffffffff, 0xffffffff))
	for _, test := range []struct {
		name            string
		packetSize, mtu int
		want            int
	}{
		{"MTUBound", 1000, 1280, 280},
		{"FullMTU", 1280, 1280, 0},
		{"MultipleMTUs", 2000, 1280, 560},
		{"NoMTU", 1000, 0, MaxMessageSize},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := device.randomPaddingAddition(test.packetSize, test.mtu); got != test.want {
				t.Fatalf("randomPaddingAddition = %d, want %d", got, test.want)
			}
		})
	}
}
