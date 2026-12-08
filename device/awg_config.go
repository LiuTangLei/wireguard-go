package device

import (
	"errors"
	"fmt"
)

const (
	// Junk datagrams may exceed the interface MTU. Bound their absolute size
	// and the complete handshake batch instead of clamping them to that MTU.
	maxAWGJunkPacketBytes = 1<<16 - 1
	maxAWGJunkPackets     = 4096
	maxAWGJunkBytes       = 64 << 20
)

type awgConfig struct {
	junk                awgJunkConfig
	headers             awgHeaderConfig
	paddings            awgPaddingConfig
	ipackets            [5]*obfChain
	headerProtectionKey HeaderCipherKey
	randomTrailers      bool
	disableCookies      bool
}

type awgJunkConfig struct {
	min   uint32
	max   uint32
	count uint32
}

type awgHeaderConfig struct {
	init      UintRange
	cookie    UintRange
	response  UintRange
	transport UintRange
}

type awgPaddingConfig struct {
	init      uint32
	response  uint32
	cookie    uint32
	transport uint32
}

var defaultAWGConfig = &awgConfig{
	headers: awgHeaderConfig{
		init:      newUintRange(MessageInitiationType, MessageInitiationType),
		response:  newUintRange(MessageResponseType, MessageResponseType),
		cookie:    newUintRange(MessageCookieReplyType, MessageCookieReplyType),
		transport: newUintRange(MessageTransportType, MessageTransportType),
	},
}

func newUintRange(lo, hi uint32) UintRange {
	var r UintRange
	r.FromUint32(lo, hi)
	return r
}

func (device *Device) getAWGConfig() *awgConfig {
	cfg := device.awg.Load()
	if cfg != nil {
		return cfg
	}
	return defaultAWGConfig
}

func (cfg *awgConfig) clone() *awgConfig {
	next := *cfg
	return &next
}

func validateAWGJunk(junk awgJunkConfig) error {
	if junk.min > junk.max {
		return fmt.Errorf("jmin (%d) must not be greater than jmax (%d)", junk.min, junk.max)
	}
	if junk.max > maxAWGJunkPacketBytes {
		return fmt.Errorf("jmax (%d) exceeds the maximum junk packet size of %d", junk.max, maxAWGJunkPacketBytes)
	}
	if junk.count > maxAWGJunkPackets {
		return fmt.Errorf("jc (%d) exceeds the maximum of %d packets per handshake", junk.count, maxAWGJunkPackets)
	}
	if uint64(junk.count)*uint64(junk.max) > maxAWGJunkBytes {
		return fmt.Errorf("jc and jmax request more than %d bytes of junk per handshake", maxAWGJunkBytes)
	}
	return nil
}

func validateAWGHeaders(headers awgHeaderConfig) error {
	all := []UintRange{headers.init, headers.response, headers.cookie, headers.transport}
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if all[i].Overlap(all[j]) {
				return errors.New("headers must not overlap")
			}
		}
	}
	return nil
}

func validateAWGPaddings(paddings awgPaddingConfig) error {
	limits := []struct {
		name  string
		value uint32
		max   int
	}{
		{"S1", paddings.init, MaxMessageSize - MessageHybridInitiationSize},
		{"S2", paddings.response, MaxMessageSize - MessageHybridResponseSize},
		{"S3", paddings.cookie, MaxMessageSize - MessageCookieReplySize},
		{"S4", paddings.transport, MaxMessageSize - MessageEncapsulatingTransportSize - MessageTransportSize},
	}
	for _, limit := range limits {
		if uint64(limit.value) > uint64(limit.max) {
			return errors.New(limit.name + " exceeds the packet buffer capacity")
		}
	}
	return nil
}
