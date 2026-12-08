package device

import "encoding/binary"

// hasHeader reports whether typ is an unmodified AWG type. Such values must
// never be mistaken for the retry bit added to a different message type.
func (cfg *awgConfig) hasHeader(typ uint32) bool {
	return cfg.headers.init.Contains(typ) || cfg.headers.response.Contains(typ) ||
		cfg.headers.cookie.Contains(typ) || cfg.headers.transport.Contains(typ)
}

func (cfg *awgConfig) canMarkHandshakeRetry(typ uint32) bool {
	return typ&handshakeRetryMask == 0 && !cfg.hasHeader(typ|handshakeRetryMask)
}

func (cfg *awgConfig) matchesHandshakeHeader(header UintRange, typ uint32) bool {
	return header.Contains(typ) ||
		typ&handshakeRetryMask != 0 && !cfg.hasHeader(typ) && header.Contains(typ&messageTypeMask)
}

func (cfg *awgConfig) handshakeIsRetry(typ uint32) bool {
	return typ&handshakeRetryMask != 0 && !cfg.hasHeader(typ)
}

// PacketIsRetry is PacketIsRetry for this device's AWG encapsulation. It reads
// the immutable current configuration without taking device or bind locks and
// never changes packet. The result is only a routing hint: a concurrently
// changed configuration can make it miss a packet encoded with the old config.
// If an AWG header cannot encode the retry bit without ambiguity, large
// handshakes are conservatively mirrored on their first attempt as well.
func (device *Device) PacketIsRetry(packet []byte) bool {
	if len(packet) < HeaderCipherNonceSize {
		return false
	}
	cfg := device.getAWGConfig()
	cipher, err := cfg.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])
	if err != nil {
		return false
	}
	var hash, header [4]byte
	if cipher != nil {
		cipher.XORKeyStream(hash[:], hash[:])
	}
	// A data packet must never become a retry merely because its payload at a
	// different padding offset happens to resemble an AWG handshake header.
	if _, typ, _ := determinePacketTypeAndPadding(packet, MessageTransportType, hash[:], cfg); typ == MessageTransportType {
		return false
	}
	size, typ, padding := determinePacketTypeAndPadding(packet, MessageUnknownType, hash[:], cfg)
	if typ != MessageInitiationType && typ != MessageResponseType {
		return false
	}
	applyHash(header[:], packet[padding:padding+4], hash[:])
	rawType := binary.LittleEndian.Uint32(header[:])
	if cfg.handshakeIsRetry(rawType) {
		return true
	}
	if !cfg.canMarkHandshakeRetry(rawType) {
		return typ == MessageInitiationType && size == MessageHybridInitiationSize ||
			typ == MessageResponseType && size == MessageHybridResponseSize
	}
	return false
}

// Random AWG trailers can make a classical handshake as large as a hybrid
// handshake. MAC1 authenticates the actual message boundary; length alone does
// not. The caller has decrypted the candidate prefix before reaching here.
func (device *Device) trimHandshakeTrailer(packet []byte, classic, hybrid int) []byte {
	if len(packet) >= classic && device.cookieChecker.CheckMAC1(packet[:classic]) {
		return packet[:classic]
	}
	if len(packet) >= hybrid && device.cookieChecker.CheckMAC1(packet[:hybrid]) {
		return packet[:hybrid]
	}
	return nil
}
