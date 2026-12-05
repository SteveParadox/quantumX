// Independent test peer: Go crypto/tls and crypto/mlkem, with no OpenSSL dependency.
// Test-only input key is a temporary unencrypted PKCS#8 file owned by pytest.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "independent peer failed:", err)
		os.Exit(1)
	}
}

func run() error {
	// mode address cert key root expectedDNS expectedSPKI group
	if len(os.Args) != 9 {
		return errors.New("invalid test arguments")
	}
	args := os.Args[1:]
	pair, err := tls.LoadX509KeyPair(args[2], args[3])
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	ca, err := os.ReadFile(args[4])
	if err != nil {
		return err
	}
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid CA")
	}
	group := tls.X25519MLKEM768
	if args[7] == "classical" {
		group = tls.X25519
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{pair}, RootCAs: roots, ClientCAs: roots,
		NextProtos: []string{"quantumx/3"}, ServerName: args[5],
		CurvePreferences: []tls.CurveID{group}, SessionTicketsDisabled: true,
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
			return errors.New("missing verified identity")
		}
		if err := cs.PeerCertificates[0].VerifyHostname(args[5]); err != nil {
			return err
		}
		pin := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
		if hex.EncodeToString(pin[:]) != args[6] {
			return errors.New("pin mismatch")
		}
		if cs.CurveID != group {
			return errors.New("group mismatch")
		}
		return nil
	}
	var conn *tls.Conn
	if args[0] == "server" {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		listener, err := net.Listen("tcp", args[1])
		if err != nil {
			return err
		}
		defer listener.Close()
		fmt.Println(listener.Addr().String())
		raw, err := listener.Accept()
		if err != nil {
			return err
		}
		conn = tls.Server(raw, cfg)
	} else {
		raw, err := net.DialTimeout("tcp", args[1], 3*time.Second)
		if err != nil {
			return err
		}
		conn = tls.Client(raw, cfg)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := conn.Handshake(); err != nil {
		return err
	}
	cs := conn.ConnectionState()
	if cs.NegotiatedProtocol != "quantumx/3" {
		return errors.New("ALPN mismatch")
	}
	if cs.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
		return errors.New("cipher mismatch")
	}
	if args[0] == "server" {
		ready := make([]byte, len("QX3 client ready\n"))
		if _, err := io.ReadFull(conn, ready); err != nil {
			return err
		}
		if !bytes.Equal(ready, []byte("QX3 client ready\n")) {
			return errors.New("preface mismatch")
		}
		if _, err := conn.Write([]byte("QX3 server ready\n")); err != nil {
			return err
		}
		header := make([]byte, 20)
		if _, err := io.ReadFull(conn, header); err != nil {
			return err
		}
		if !bytes.Equal(header[:4], []byte{'Q', 'X', '3', 0}) ||
			header[4] != 3 || header[5] != 1 || binary.BigEndian.Uint16(header[6:8]) != 0 ||
			binary.BigEndian.Uint64(header[8:16]) != 0 {
			return errors.New("invalid frame")
		}
		size := binary.BigEndian.Uint32(header[16:])
		if size > 65536 {
			return errors.New("oversized frame")
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(conn, body); err != nil {
			return err
		}
		if _, err := conn.Write(append(header, body...)); err != nil {
			return err
		}
		termination := make([]byte, 20)
		if _, err := io.ReadFull(conn, termination); err != nil {
			return err
		}
		if !bytes.Equal(termination[:8], []byte{'Q', 'X', '3', 0, 3, 2, 0, 0}) ||
			binary.BigEndian.Uint64(termination[8:16]) != 1 ||
			binary.BigEndian.Uint32(termination[16:]) != 0 {
			return errors.New("invalid application termination")
		}
	} else {
		if _, err := conn.Write([]byte("QX3 client ready\n")); err != nil {
			return err
		}
		ready := make([]byte, len("QX3 server ready\n"))
		if _, err := io.ReadFull(conn, ready); err != nil {
			return err
		}
		if !bytes.Equal(ready, []byte("QX3 server ready\n")) {
			return errors.New("preface mismatch")
		}
		payload := []byte("independent-Go-client")
		header := make([]byte, 20)
		copy(header, []byte{'Q', 'X', '3', 0, 3, 1})
		binary.BigEndian.PutUint32(header[16:], uint32(len(payload)))
		expected := append(header, payload...)
		if _, err := conn.Write(expected); err != nil {
			return err
		}
		actual := make([]byte, len(expected))
		if _, err := io.ReadFull(conn, actual); err != nil {
			return err
		}
		if !bytes.Equal(actual, expected) {
			return errors.New("echo mismatch")
		}
		termination := make([]byte, 20)
		copy(termination, []byte{'Q', 'X', '3', 0, 3, 2})
		binary.BigEndian.PutUint64(termination[8:16], 1)
		if _, err := conn.Write(termination); err != nil {
			return err
		}
	}
	binding, err := cs.ExportKeyingMaterial("EXPORTER-Channel-Binding", []byte{}, 32)
	if err != nil {
		return err
	}
	fmt.Printf("BINDING %x\n", binding)
	// Full bounded TLS shutdown: CloseWrite sends close_notify but leaves reading
	// available. io.EOF from crypto/tls authenticates the reciprocal close_notify;
	// abrupt EOF yields io.ErrUnexpectedEOF and fails this independent peer.
	if err := conn.CloseWrite(); err != nil {
		return err
	}
	var final [1]byte
	if n, err := conn.Read(final[:]); n != 0 || err != io.EOF {
		return errors.New("missing reciprocal TLS close_notify")
	}
	fmt.Printf("PASS TLSv1.3 %s mutual-X509 AES-256-GCM quantumx/3 reciprocal-close-notify\n", cs.CurveID)
	return nil
}
