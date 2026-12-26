package aead

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/Asutorufa/yuhaiin/pkg/utils/system"
	"golang.org/x/crypto/chacha20"
)

// The hybrid handshake is one message in each direction:
//
//	salt(32) | ChaCha20(time(8) | X25519 public key(32) | ML-KEM-768 part) | HMAC-SHA256(32)
//
// The ML-KEM part is the encapsulation key from the client and the ciphertext
// from the server. The header key and the MAC key come from the password and the
// sender's salt. The server's MAC also covers the client's whole message.
//
// The session keys are derived from the X25519 secret, the ML-KEM secret and
// the password, bound to the hash of both messages. Recorded traffic therefore
// stays closed as long as either key exchange holds, even if the password leaks.
const (
	hybridSaltSize  = 32
	hybridTimeSize  = 8
	hybridX25519    = 32
	hybridKEMOffset = hybridSaltSize + hybridTimeSize + hybridX25519
	hybridTimeSkew  = 30 // seconds

	hybridClientHelloSize = hybridKEMOffset + mlkem.EncapsulationKeySize768 + sha256.Size
	hybridServerHelloSize = hybridKEMOffset + mlkem.CiphertextSize768 + sha256.Size

	hybridClientLabel = "yuhaiin aead mlkem768 v1 client"
	hybridServerLabel = "yuhaiin aead mlkem768 v1 server"
)

func (h *encryptedHandshaker) hybridClient(conn net.Conn) (net.Conn, error) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	clientHello, err := h.sealHello(hybridClientLabel, nil, private.PublicKey(), kem.EncapsulationKey().Bytes())
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(clientHello); err != nil {
		return nil, err
	}

	serverHello := make([]byte, hybridServerHelloSize)
	if _, err := io.ReadFull(conn, serverHello); err != nil {
		return nil, err
	}
	public, ciphertext, err := h.openHello(hybridServerLabel, clientHello, serverHello)
	if err != nil {
		return nil, err
	}
	ecdhSecret, err := private.ECDH(public)
	if err != nil {
		return nil, err
	}
	kemSecret, err := kem.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	client, server, err := h.hybridKeys(ecdhSecret, kemSecret, clientHello, serverHello)
	if err != nil {
		return nil, err
	}
	return NewConn(conn, server.nonce, client.nonce, server.aead, client.aead), nil
}

func (h *encryptedHandshaker) hybridServer(conn net.Conn) (net.Conn, error) {
	clientHello := make([]byte, hybridClientHelloSize)
	if _, err := io.ReadFull(conn, clientHello); err != nil {
		return nil, err
	}
	public, encapsulationKey, err := h.openHello(hybridClientLabel, nil, clientHello)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.NewEncapsulationKey768(encapsulationKey)
	if err != nil {
		return nil, err
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ecdhSecret, err := private.ECDH(public)
	if err != nil {
		return nil, err
	}
	kemSecret, ciphertext := kem.Encapsulate()
	serverHello, err := h.sealHello(hybridServerLabel, clientHello, private.PublicKey(), ciphertext)
	if err != nil {
		return nil, err
	}
	client, server, err := h.hybridKeys(ecdhSecret, kemSecret, clientHello, serverHello)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(serverHello); err != nil {
		return nil, err
	}
	return NewConn(conn, client.nonce, server.nonce, client.aead, server.aead), nil
}

// sealHello builds a handshake message. transcript is what came before it.
func (h *encryptedHandshaker) sealHello(label string, transcript []byte, public *ecdh.PublicKey, kem []byte) ([]byte, error) {
	hello := make([]byte, hybridSaltSize, hybridKEMOffset+len(kem)+sha256.Size)
	rand.Read(hello)
	hello = binary.BigEndian.AppendUint64(hello, uint64(system.NowUnix()))
	hello = append(hello, public.Bytes()...)
	hello = append(hello, kem...)
	stream, macKey, err := h.helloKeys(label, hello[:hybridSaltSize])
	if err != nil {
		return nil, err
	}
	stream.XORKeyStream(hello[hybridSaltSize:], hello[hybridSaltSize:])
	return append(hello, helloMAC(macKey, transcript, hello)...), nil
}

// openHello authenticates hello and returns its key shares. hello is unchanged.
func (h *encryptedHandshaker) openHello(label string, transcript, hello []byte) (*ecdh.PublicKey, []byte, error) {
	sealed, mac := hello[:len(hello)-sha256.Size], hello[len(hello)-sha256.Size:]
	stream, macKey, err := h.helloKeys(label, sealed[:hybridSaltSize])
	if err != nil {
		return nil, nil, err
	}
	if !hmac.Equal(mac, helloMAC(macKey, transcript, sealed)) {
		return nil, nil, errors.New("can't verify handshake")
	}
	plain := make([]byte, len(sealed)-hybridSaltSize)
	stream.XORKeyStream(plain, sealed[hybridSaltSize:])
	sent := int64(binary.BigEndian.Uint64(plain))
	if now := system.NowUnix(); sent < now-hybridTimeSkew || sent > now+hybridTimeSkew {
		return nil, nil, errors.New("bad timestamp")
	}
	public, err := ecdh.X25519().NewPublicKey(plain[hybridTimeSize : hybridTimeSize+hybridX25519])
	if err != nil {
		return nil, nil, err
	}
	return public, plain[hybridTimeSize+hybridX25519:], nil
}

func (h *encryptedHandshaker) helloKeys(label string, salt []byte) (*chacha20.Cipher, []byte, error) {
	material, err := hkdf.Key(sha256.New, h.password, salt, label+" hello", chacha20.KeySize+chacha20.NonceSize+sha256.Size)
	if err != nil {
		return nil, nil, fmt.Errorf("derive handshake keys failed: %w", err)
	}
	key, rest := material[:chacha20.KeySize], material[chacha20.KeySize:]
	stream, err := chacha20.NewUnauthenticatedCipher(key, rest[:chacha20.NonceSize])
	return stream, rest[chacha20.NonceSize:], err
}

func helloMAC(key, transcript, sealed []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(transcript)
	mac.Write(sealed)
	return mac.Sum(nil)
}

type trafficKey struct {
	aead  cipher.AEAD
	nonce []byte
}

func (h *encryptedHandshaker) hybridKeys(ecdhSecret, kemSecret, clientHello, serverHello []byte) (client, server trafficKey, err error) {
	// Both secrets have a fixed length, so the concatenation is unambiguous.
	secret := make([]byte, 0, len(ecdhSecret)+len(kemSecret)+len(h.password))
	secret = append(secret, ecdhSecret...)
	secret = append(secret, kemSecret...)
	secret = append(secret, h.password...)
	prk, err := hkdf.Extract(sha256.New, secret, clientHello[:hybridSaltSize])
	if err != nil {
		return client, server, err
	}
	transcript := sha256.New()
	transcript.Write(clientHello)
	transcript.Write(serverHello)
	hash := string(transcript.Sum(nil))

	derive := func(label string) (trafficKey, error) {
		size := h.aead.KeySize()
		material, err := hkdf.Expand(sha256.New, prk, label+" "+string(h.aead.Name())+hash, size+h.aead.NonceSize())
		if err != nil {
			return trafficKey{}, err
		}
		aead, err := h.aead.New(material[:size])
		return trafficKey{aead: aead, nonce: material[size:]}, err
	}
	if client, err = derive(hybridClientLabel); err != nil {
		return client, server, err
	}
	server, err = derive(hybridServerLabel)
	return client, server, err
}
