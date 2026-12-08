package device

import (
	"bytes"
	"encoding/binary"
	"expvar"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestAWGHybridDevicePing(t *testing.T) {
	for _, hybrid := range []bool{false, true} {
		for _, highHeaders := range []bool{false, true} {
			for _, trailers := range []bool{false, true} {
				t.Run(fmt.Sprintf("hybrid=%v/highHeaders=%v/trailers=%v", hybrid, highHeaders, trailers), func(t *testing.T) {
					initHeader, responseHeader := uint32(123456), uint32(67543)
					if highHeaders {
						initHeader |= handshakeRetryMask
						responseHeader |= handshakeRetryMask
					}
					pair := genAWGTestPair(t, false, hybrid,
						"s1", "24", "s2", "28", "s3", "32", "s4", "36",
						"h1", fmt.Sprint(initHeader), "h2", fmt.Sprint(responseHeader),
						"h3", "123123", "h4", "32345",
						"header_protection_key", strings.Repeat("42", HeaderCipherKeySize),
						"random_trailers", strconv.FormatBool(trailers),
					)
					pair.Send(t, Ping, nil)
					pair.Send(t, Pong, nil)
				})
			}
		}
	}
}

func TestAWGHybridCookieHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cookies expvar.Int
		pair := genTestPairConfig(t, false, true, 1, []string{
			"s1", "24", "s2", "28", "s3", "32", "s4", "36",
			"h1", "123456", "h2", "67543", "h3", "123123", "h4", "32345",
			"header_protection_key", strings.Repeat("42", HeaderCipherKeySize),
			"random_trailers", "true",
		}, []Option{WithMetrics(Metrics{MessageCookieReplyTXAttempt: &cookies})})
		pair[0].dev.rate.underLoadUntil.Store(time.Now().Add(time.Minute).UnixNano())
		pair.Send(t, Ping, nil)
		pair.Send(t, Pong, nil)
		if cookies.Value() == 0 {
			t.Fatal("hybrid handshake bypassed the cookie challenge")
		}
	})
}

func TestAWGHybridTrailerBoundary(t *testing.T) {
	dev := new(Device)
	key := NoisePublicKey{1, 2, 3}
	dev.cookieChecker.Init(key)
	var generator CookieGenerator
	generator.Init(key)
	for _, sizes := range [][2]int{{MessageInitiationSize, MessageHybridInitiationSize}, {MessageResponseSize, MessageHybridResponseSize}} {
		for _, actual := range sizes {
			packet := bytes.Repeat([]byte{0x73}, sizes[1]+37)
			generator.AddMacs(packet[:actual])
			if got := dev.trimHandshakeTrailer(packet, sizes[0], sizes[1]); len(got) != actual {
				t.Errorf("message %d with large trailer: size = %d", actual, len(got))
			}
			packet[7] ^= 1
			if got := dev.trimHandshakeTrailer(packet, sizes[0], sizes[1]); got != nil {
				t.Errorf("message %d with invalid MAC1 accepted", actual)
			}
		}
	}
}

func TestAWGPacketIsRetry(t *testing.T) {
	for _, protected := range []bool{false, true} {
		for _, highHeaders := range []bool{false, true} {
			t.Run(fmt.Sprintf("protected=%v/highHeaders=%v", protected, highHeaders), func(t *testing.T) {
				cfg := defaultAWGConfig.clone()
				initHeader, responseHeader := uint32(123456), uint32(67543)
				if highHeaders {
					initHeader |= handshakeRetryMask
					responseHeader |= handshakeRetryMask
				}
				cfg.headers.init = newUintRange(initHeader, initHeader)
				cfg.headers.response = newUintRange(responseHeader, responseHeader)
				transportHeader := uint32(32345) | handshakeRetryMask
				cfg.headers.transport = newUintRange(transportHeader, transportHeader)
				cfg.paddings = awgPaddingConfig{init: 24, response: 28, cookie: 32, transport: 36}
				if protected {
					for i := range cfg.headerProtectionKey {
						cfg.headerProtectionKey[i] = 0x42
					}
				}
				dev := new(Device)
				dev.awg.Store(cfg)
				for _, tc := range []struct {
					name    string
					padding uint32
					size    int
					header  uint32
					want    bool
				}{
					{"initial", cfg.paddings.init, MessageHybridInitiationSize, initHeader, highHeaders},
					{"retry", cfg.paddings.init, MessageHybridInitiationSize, initHeader | handshakeRetryMask, true},
					{"response", cfg.paddings.response, MessageHybridResponseSize, responseHeader, highHeaders},
					{"response retry", cfg.paddings.response, MessageHybridResponseSize, responseHeader | handshakeRetryMask, true},
					{"classical", cfg.paddings.init, MessageInitiationSize, initHeader, false},
					{"transport", cfg.paddings.transport, MessageHybridInitiationSize, transportHeader, false},
				} {
					t.Run(tc.name, func(t *testing.T) {
						packet := awgTestPacket(tc.padding, tc.size, tc.header, 0)
						cipher, err := cfg.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])
						if err != nil {
							t.Fatal(err)
						}
						if cipher != nil {
							cipher.XORKeyStream(packet[tc.padding:], packet[tc.padding:])
						}
						before := bytes.Clone(packet)
						if got := dev.PacketIsRetry(packet); got != tc.want {
							t.Errorf("PacketIsRetry = %v, want %v", got, tc.want)
						}
						if !bytes.Equal(packet, before) {
							t.Fatal("retry inspection modified packet")
						}
					})
				}
			})
		}
	}
}

func TestAWGRetryHeaderCollision(t *testing.T) {
	cfg := defaultAWGConfig.clone()
	cfg.headers.init = newUintRange(7, 7)
	transportHeader := uint32(7) | handshakeRetryMask
	cfg.headers.transport = newUintRange(transportHeader, transportHeader)
	dev := new(Device)
	dev.awg.Store(cfg)
	if cfg.canMarkHandshakeRetry(7) {
		t.Fatal("retry marker aliases transport")
	}
	packet := awgTestPacket(0, MessageHybridInitiationSize, 7, 0)
	if !dev.PacketIsRetry(packet) {
		t.Fatal("large handshake without a usable retry bit must be mirrored")
	}
	binary.LittleEndian.PutUint32(packet, transportHeader)
	if dev.PacketIsRetry(packet) {
		t.Fatal("transport was misclassified as a retry")
	}
}

func TestCPSLengthValidation(t *testing.T) {
	dev := newAWGUnitTestDevice(t)
	for _, tag := range []string{"r", "rc", "rd", "dz"} {
		t.Run(tag, func(t *testing.T) {
			previous := dev.getAWGConfig()
			if err := dev.IpcSet(uapiCfg("i1", "<"+tag+" -1>")); err == nil || !strings.Contains(err.Error(), tag) {
				t.Fatalf("negative %s length error = %v", tag, err)
			}
			if dev.getAWGConfig() != previous {
				t.Fatal("invalid CPS replaced the configuration snapshot")
			}
			chain, err := newObfChain("<" + tag + " 0>")
			if err != nil {
				t.Fatal(err)
			}
			if got := chain.ObfuscatedLen(0); got != 0 {
				t.Fatalf("zero length = %d", got)
			}
			chain.Obfuscate(nil, nil)
		})
	}
}

func TestAWGJunkSizeValidation(t *testing.T) {
	dev := newAWGUnitTestDevice(t)
	if err := dev.IpcSet(uapiCfg("jmin", "50", "jmax", "100", "jc", "2")); err != nil {
		t.Fatal(err)
	}
	previous := dev.getAWGConfig()
	if err := dev.IpcSet(uapiCfg("jmin", "500", "jc", "3")); err == nil || !strings.Contains(err.Error(), "jmin") {
		t.Fatalf("inverted junk range error = %v", err)
	}
	if dev.getAWGConfig() != previous {
		t.Fatal("invalid junk range replaced the configuration snapshot")
	}
	// Both bounds are staged before validation, so increasing them together
	// does not compare the new minimum with the old maximum.
	if err := dev.IpcSet(uapiCfg("jmin", "500", "jmax", "1000")); err != nil {
		t.Fatal(err)
	}
	if got := dev.getAWGConfig().junk; got.min != 500 || got.max != 1000 || got.count != 2 {
		t.Fatalf("junk configuration = %+v", got)
	}
	if err := dev.IpcSet(uapiCfg("jmin", "1000", "jmax", "1000")); err != nil {
		t.Fatalf("equal junk bounds: %v", err)
	}
}
