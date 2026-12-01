// Command echpeer is HttpAsm's Encrypted Client Hello interop peer (M2 step 4f5, RFC 9849): Go's
// crypto/tls - an implementation written apart from the library - as an ECH client or server,
// driven by HttpAsm's tests (TlsEchInteropTests) over one loopback TCP connection. Every outcome
// is printed as one line the tests read; every wait has a deadline, so a stuck peer fails a test
// instead of hanging it.
//
// Server: echpeer server ADDR CERT KEY ECHCONFIG ECHKEY [p256]
//
//	listens on ADDR (port 0: the kernel's choice, printed first as "listening HOST:PORT"),
//	serves one connection with CERT and KEY (PEM files) and one ECH key (ECHCONFIG: an ECHConfig's
//	octets in hex, DHKEM(X25519) - the one KEM Go serves; ECHKEY: its private key in hex; sent as
//	the retry configs when ECH is rejected), prints "ech accepted SNI" or "ech rejected SNI" (SNI:
//	the name of the hello the handshake answered) or "handshake ERROR", then echoes one line of
//	application data back. With "p256" the server takes P-256 alone (CurvePreferences), so a
//	client sharing another group is sent a HelloRetryRequest: ECH through a retry (RFC 9849
//	6.1.5, 7.1.1).
//
// Client: echpeer client ADDR SNI ECHCONFIGLIST ROOT
//
//	connects to ADDR offering ECH with ECHCONFIGLIST (hex, its length first), the inner hello
//	naming SNI; on success writes "ping\n", reads the echo, prints "ech accepted SUBJECT ECHO"
//	(or "ech not accepted ...") and closes gracefully (its close_notify, the server's read to
//	EOF, then the socket: no reset for the server's pump to race); when the server rejected ECH,
//	Go's ECHRejectionError - the
//	handshake completed with the outer hello, its certificate verified for the config's
//	public_name (RFC 9849 6.1.7) against ROOT (a PEM file: the tests' self-signed certificate
//	as the one trusted root), ech_required sent - prints "ech rejected RETRYHEX" (the server's
//	retry configs, hex); anything else prints "error ERROR". An accepted handshake's certificate
//	is not verified (the tests' own): ECH's own outcome is what the tests check.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// deadline bounds every network wait: the tests' own timeouts are longer, so a peer that stops
// answering is reported as an error line, not a killed process.
const deadline = 60 * time.Second

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: echpeer server|client ...")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "server":
		err = server(os.Args[2:])
	case "client":
		err = client(os.Args[2:])
	default:
		err = fmt.Errorf("unknown mode %q", os.Args[1])
	}
	if err != nil {
		// a usage or setup failure (bad hex, unreadable files, no listener): the tests see the
		// line and the exit status
		fmt.Println("error", err)
		os.Exit(1)
	}
}

// server serves one connection with one ECH key and reports whether ECH was accepted.
func server(args []string) error {
	if len(args) < 5 {
		return errors.New("server ADDR CERT KEY ECHCONFIG ECHKEY [p256]")
	}
	// nil: Go's default groups; P-256 alone when asked, which makes a client that shares
	// X25519 (or a hybrid) go through a HelloRetryRequest
	var curves []tls.CurveID
	if len(args) > 5 {
		if args[5] != "p256" {
			return fmt.Errorf("unknown server option %q", args[5])
		}
		curves = []tls.CurveID{tls.CurveP256}
	}
	cert, err := tls.LoadX509KeyPair(args[1], args[2])
	if err != nil {
		return err
	}
	config, err := hex.DecodeString(args[3])
	if err != nil {
		return err
	}
	key, err := hex.DecodeString(args[4])
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", args[0])
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Println("listening", listener.Addr().String())
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(deadline))
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(deadline))
	tlsConn := tls.Server(conn, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{
			{Config: config, PrivateKey: key, SendAsRetry: true},
		},
	})
	if err := tlsConn.Handshake(); err != nil {
		// a refused handshake is an outcome the tests check (an alert our client sent, say)
		fmt.Println("handshake", err)
		return nil
	}
	state := tlsConn.ConnectionState()
	if state.ECHAccepted {
		fmt.Println("ech accepted", state.ServerName)
	} else {
		fmt.Println("ech rejected", state.ServerName)
	}
	line, err := bufio.NewReader(tlsConn).ReadString('\n')
	if err != nil {
		// the client's alert after a completed handshake (ech_required ends a rejected one)
		fmt.Println("read", err)
		return nil
	}
	tlsConn.Write([]byte(line))
	return nil
}

// client connects offering ECH and reports the outcome.
func client(args []string) error {
	if len(args) < 4 {
		return errors.New("client ADDR SNI ECHCONFIGLIST ROOT")
	}
	root, err := os.ReadFile(args[3])
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(root) {
		return errors.New("no certificate in " + args[3])
	}
	list, err := hex.DecodeString(args[2])
	if err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: deadline, Deadline: time.Now().Add(deadline)}
	conn, err := tls.DialWithDialer(dialer, "tcp", args[0], &tls.Config{
		ServerName:                     args[1],
		InsecureSkipVerify:             true,
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: list,
		// a rejection authenticates the outer handshake for the public name (6.1.7) whatever
		// InsecureSkipVerify says: Go verifies the chain against RootCAs then (its rejection
		// callback cannot do it: Go calls that before the peer's certificates are set)
		RootCAs: roots,
	})
	var rejection *tls.ECHRejectionError
	if errors.As(err, &rejection) {
		fmt.Println("ech rejected", hex.EncodeToString(rejection.RetryConfigList))
		return nil
	}
	if err != nil {
		fmt.Println("error", err)
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(deadline))
	state := conn.ConnectionState()
	subject := ""
	if len(state.PeerCertificates) > 0 {
		subject = state.PeerCertificates[0].Subject.CommonName
	}
	if _, err := conn.Write([]byte("ping\n")); err != nil {
		fmt.Println("error", err)
		return nil
	}
	echo, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		fmt.Println("error", err)
		return nil
	}
	verdict := "ech accepted"
	if !state.ECHAccepted {
		verdict = "ech not accepted"
	}
	fmt.Println(verdict, subject, strings.TrimSpace(echo))
	// a graceful end: our close_notify, then the server's read to EOF before the socket closes
	// (deferred), so neither side closes with octets unread - which TCP answers with a reset,
	// failing the tests' server pump on a race
	conn.CloseWrite()
	io.Copy(io.Discard, conn)
	return nil
}
