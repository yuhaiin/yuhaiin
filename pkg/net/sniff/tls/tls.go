package tls

import (
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

const (
	recordHeaderLen          = 5
	recordTypeHandshake      = 0x16
	handshakeTypeClientHello = 1
	extensionServerName      = 0
	serverNameTypeHost       = 0
)

// Sniff returns the SNI server name inside the TLS ClientHello in buf, or the
// empty string. The ClientHello must be in the first record. Only the returned
// name is allocated.
func Sniff(buf []byte) (sni string) {
	if len(buf) < recordHeaderLen || buf[0] != recordTypeHandshake {
		return ""
	}

	recLen := int(buf[3])<<8 | int(buf[4]) // ignoring version in hdr[1:3]
	if len(buf) < recordHeaderLen+recLen {
		return ""
	}

	s := cryptobyte.String(buf[recordHeaderLen : recordHeaderLen+recLen])
	var messageType uint8
	var hello, ignored, extensions cryptobyte.String
	if !s.ReadUint8(&messageType) || messageType != handshakeTypeClientHello ||
		!s.ReadUint24LengthPrefixed(&hello) ||
		!hello.Skip(2+32) || // legacy version, random
		!hello.ReadUint8LengthPrefixed(&ignored) || // session ID
		!hello.ReadUint16LengthPrefixed(&ignored) || // cipher suites
		!hello.ReadUint8LengthPrefixed(&ignored) || // compression methods
		!hello.ReadUint16LengthPrefixed(&extensions) {
		return ""
	}

	for !extensions.Empty() {
		var extension uint16
		var data cryptobyte.String
		if !extensions.ReadUint16(&extension) || !extensions.ReadUint16LengthPrefixed(&data) {
			return ""
		}
		if extension == extensionServerName {
			return serverName(data)
		}
	}
	return ""
}

// serverName parses the server_name extension of RFC 6066, section 3.
func serverName(data cryptobyte.String) string {
	var names cryptobyte.String
	if !data.ReadUint16LengthPrefixed(&names) {
		return ""
	}
	for !names.Empty() {
		var nameType uint8
		var name cryptobyte.String
		if !names.ReadUint8(&nameType) || !names.ReadUint16LengthPrefixed(&name) {
			return ""
		}
		if nameType != serverNameTypeHost {
			continue
		}
		// A literal name has no trailing dot.
		if host := string(name); !strings.HasSuffix(host, ".") {
			return host
		}
		return ""
	}
	return ""
}
