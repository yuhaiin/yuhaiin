package reality

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"
)

// REALITY hides its own handshake in records of the same length as the decoy's.
// The ML-DSA-65 signature travels in the certificate, so a decoy with a short
// certificate chain leaves no room for it and every handshake would fail.
const (
	// mldsaCertificateRecord is the smallest TLS record that holds the
	// Certificate message with the signature.
	mldsaCertificateRecord = 3550
	// mldsaFlightRecord is the smallest record that holds everything from
	// EncryptedExtensions to Finished, for decoys that send one record.
	mldsaFlightRecord = 3750
	// combinedFlightRecord is the record length above which REALITY treats the
	// first encrypted record as the whole flight.
	combinedFlightRecord = 512

	decoyProbeTimeout = 5 * time.Second
)

// mldsaListener serves REALITY with an ML-DSA-65 key while the decoy leaves
// room for the signature, and without the key otherwise. Without it, clients
// that set mldsa65_verify still refuse the server; the others keep working.
type mldsaListener struct {
	net.Listener
	config atomic.Pointer[reality.Config]
	probed chan struct{}
	conns  chan net.Conn
	ctx    context.Context
	cancel context.CancelCauseFunc
}

func newMLDSAListener(inner net.Listener, config *reality.Config) *mldsaListener {
	go reality.DetectPostHandshakeRecordsLens(config)
	l := &mldsaListener{Listener: inner, probed: make(chan struct{}), conns: make(chan net.Conn)}
	l.ctx, l.cancel = context.WithCancelCause(context.Background())
	l.config.Store(config)
	go l.probe(config)
	go l.serve()
	return l
}

func (l *mldsaListener) serve() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			l.cancel(err)
			return
		}
		go l.handshake(conn)
	}
}

func (l *mldsaListener) handshake(conn net.Conn) {
	// The library can panic on malformed input; it recovers in the same way.
	defer func() {
		if r := recover(); r != nil {
			log.Debug("REALITY handshake panic", "err", r)
			_ = conn.Close()
		}
	}()
	select {
	case <-l.probed:
	case <-l.ctx.Done():
		_ = conn.Close()
		return
	}
	tlsConn, err := reality.Server(l.ctx, conn, l.config.Load())
	if err != nil {
		return
	}
	select {
	case l.conns <- tlsConn:
	case <-l.ctx.Done():
		_ = tlsConn.Close()
	}
}

func (l *mldsaListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.ctx.Done():
		return nil, context.Cause(l.ctx)
	}
}

func (l *mldsaListener) Close() error {
	l.cancel(net.ErrClosed)
	return l.Listener.Close()
}

// probe measures the decoy. Connections wait for the first attempt only: a
// decoy that is unreachable now cannot serve them anyway.
func (l *mldsaListener) probe(config *reality.Config) {
	delay := 5 * time.Second
	for first := true; ; first = false {
		err := probeMLDSARoom(l.ctx, config)
		if errors.Is(err, errDecoyTooSmall) {
			log.Warn("REALITY ML-DSA-65 is disabled because the decoy's certificate is too small to hide the signature; "+
				"clients with mldsa65_verify will be refused. Choose a decoy with a longer certificate chain",
				"dest", config.Dest, "err", err)
			classical := config.Clone()
			classical.Mldsa65Key = nil
			l.config.Store(classical)
		} else if err != nil {
			log.Debug("REALITY decoy probe failed", "dest", config.Dest, "err", err)
		}
		if first {
			close(l.probed)
		}
		if err == nil || errors.Is(err, errDecoyTooSmall) {
			return
		}
		select {
		case <-l.ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, 5*time.Minute)
	}
}

var errDecoyTooSmall = errors.New("not enough room for an ML-DSA-65 signature")

func probeMLDSARoom(ctx context.Context, config *reality.Config) error {
	for name := range config.ServerNames {
		records, err := decoyFlight(ctx, config, name)
		if err != nil {
			return err
		}
		if err := mldsaRoom(records); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// mldsaRoom takes the lengths of the decoy's encrypted handshake records.
func mldsaRoom(records []int) error {
	switch {
	case len(records) == 0:
		return errors.New("the decoy sent no encrypted TLS 1.3 record")
	case records[0] > combinedFlightRecord:
		if records[0] < mldsaFlightRecord {
			return fmt.Errorf("%w: handshake record has %d bytes, need %d", errDecoyTooSmall, records[0], mldsaFlightRecord)
		}
	case len(records) == 1:
		return errors.New("the decoy sent no certificate record")
	case records[1] < mldsaCertificateRecord:
		return fmt.Errorf("%w: certificate record has %d bytes, need %d", errDecoyTooSmall, records[1], mldsaCertificateRecord)
	}
	return nil
}

// decoyFlight handshakes with the decoy as REALITY clients do and returns the
// length of each encrypted record it sent, headers included.
func decoyFlight(ctx context.Context, config *reality.Config, name string) ([]int, error) {
	ctx, cancel := context.WithTimeout(ctx, decoyProbeTimeout)
	defer cancel()
	conn, err := config.DialContext(ctx, config.Type, config.Dest)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	recorder := &recordingConn{Conn: conn}
	client := utls.UClient(recorder, &utls.Config{
		ServerName: name,
		// Only record lengths matter. REALITY relays the decoy without
		// checking its certificate, so the probe does not either.
		InsecureSkipVerify: true, //nolint:gosec
	}, utls.HelloChrome_Auto)
	if err := client.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return encryptedRecords(recorder.data.Bytes()), nil
}

func encryptedRecords(data []byte) (records []int) {
	const header, applicationData = 5, 23
	for len(data) >= header {
		length := header + int(binary.BigEndian.Uint16(data[3:5]))
		if data[0] == applicationData {
			records = append(records, length)
		}
		data = data[min(length, len(data)):]
	}
	return records
}

type recordingConn struct {
	net.Conn
	data bytes.Buffer
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.data.Write(p[:n])
	return n, err
}
