//go:build ignore

// An independent Go peer checks actual TLS PSK acceptance and cache-loss fallback.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	const tenant = "2558fd76-afc7-466e-9613-6b715296a526"
	const serverID = "00000000-0000-4000-8000-000000000004"
	const clientID = "00000000-0000-4000-8000-000000000005"
	role := os.Args[3]
	// leaf-server-issued / leaf-server-twin: the peer also sends a P-256 copy of
	// its Lite Device CA (same key, subject and SKI) that does not chain to
	// the receiver's roots: issued by an undelivered Lite parent, or the twin.
	leafServer := strings.HasPrefix(role, "leaf-server")
	// issued-pin-server: the native board pins the issued Lite Device CA.
	issuedPin := role == "issued-pin-server"
	classicalPair := role == "classical-pair"
	rejectDowngrade := strings.HasPrefix(role, "reject-")
	dir, e := os.MkdirTemp("", "lite-resumption-")
	must(e)
	defer os.RemoveAll(dir)
	var rootKey crypto.Signer
	if os.Args[2] == "mldsa65" {
		rootKey, e = mldsa.GenerateKey(mldsa.MLDSA65())
	} else {
		rootKey, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	must(e)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, e := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
	must(e)
	parsedRoot, e := x509.ParseCertificate(rootDER)
	must(e)
	leaf := func(id string, serial int64, issuer *x509.Certificate, issuerKey crypto.Signer) (tls.Certificate, []byte) {
		var key crypto.Signer
		if os.Args[2] == "mldsa65" && id == clientID && role != "pair" && !classicalPair && !leafServer {
			key, e = mldsa.GenerateKey(mldsa.MLDSA65())
		} else {
			key, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}
		must(e)
		uri, e := url.Parse("spiffe://wendy.sh/tenant/" + tenant + "/device/" + id)
		must(e)
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: id}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}, URIs: []*url.URL{uri}}
		der, e := x509.CreateCertificate(rand.Reader, cert, issuer, key.Public(), issuerKey)
		must(e)
		keyDER, e := x509.MarshalPKCS8PrivateKey(key)
		must(e)
		return tls.Certificate{Certificate: [][]byte{der, issuer.Raw}, PrivateKey: key}, keyDER
	}
	server, keyDER := leaf(serverID, 2, parsedRoot, rootKey)
	clientIssuer, clientIssuerKey := parsedRoot, rootKey
	liteKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	// The P-256 Lite Device CA as pki-core serves it with X-Wendy-Lite-Anchor:
	// issued by a Lite parent that boards never receive, or the twin.
	p256LiteCA := func(issued bool) *x509.Certificate {
		ca := &x509.Certificate{SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: tenant + " Lite Device CA"},
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			MaxPathLenZero: true, NotBefore: root.NotBefore, NotAfter: root.NotAfter, SignatureAlgorithm: x509.ECDSAWithSHA256}
		parent, signer := ca, crypto.Signer(liteKey)
		if issued {
			parentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			must(err)
			parent = &x509.Certificate{Subject: pkix.Name{CommonName: tenant + " Lite Parent CA"}, SubjectKeyId: []byte{1, 2, 3, 4}}
			signer = parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, ca, parent, liteKey.Public(), signer)
		must(err)
		parsed, err := x509.ParseCertificate(der)
		must(err)
		return parsed
	}
	if issuedPin {
		issuedCA := p256LiteCA(true)
		server, keyDER = leaf(serverID, 2, issuedCA, liteKey)
		clientIssuer, clientIssuerKey, rootDER, parsedRoot = issuedCA, liteKey, issuedCA.Raw, issuedCA
	}
	if leafServer || classicalPair {
		// Same signing key and CA name across an EST renewal. Changing only
		// the CA presentation must still invalidate its cached ticket.
		for i, name := range []string{"peer-issuer.der", "renewed-peer-issuer.der"} {
			ca := &x509.Certificate{SerialNumber: big.NewInt(10 + int64(i)),
				Subject: pkix.Name{CommonName: tenant + " Lite Device CA"},
				IsCA:    true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLenZero: true,
				NotBefore: root.NotBefore, NotAfter: root.NotAfter}
			der, err := x509.CreateCertificate(rand.Reader, ca, parsedRoot, liteKey.Public(), rootKey)
			must(err)
			clientIssuer, err = x509.ParseCertificate(der)
			must(err)
			must(os.WriteFile(filepath.Join(dir, name), der, 0600))
		}
		clientIssuerKey = liteKey
	}
	client, clientKey := leaf(clientID, 3, clientIssuer, clientIssuerKey)
	switch role {
	case "leaf-server":
		client.Certificate = client.Certificate[:1]
	case "leaf-server-issued", "leaf-server-twin":
		client.Certificate[1] = p256LiteCA(role == "leaf-server-issued").Raw
	}
	for name, data := range map[string][]byte{"key.der": keyDER, "cert.der": append(append([]byte{}, server.Certificate[0]...), rootDER...), "root.der": rootDER} {
		must(os.WriteFile(filepath.Join(dir, name), data, 0600))
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsedRoot)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	must(e)
	defer listener.Close()

	if role == "pair" || classicalPair {
		must(os.WriteFile(filepath.Join(dir, "peer-key.der"), clientKey, 0600))
		must(os.WriteFile(filepath.Join(dir, "peer-cert.der"), append(client.Certificate[0], clientIssuer.Raw...), 0600))
		child := func(key, cert, self, peer, role string) *exec.Cmd {
			cmd := exec.Command(os.Args[1], filepath.Join(dir, key), filepath.Join(dir, cert), filepath.Join(dir, "root.der"), strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), tenant, self, peer, role)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			must(cmd.Start())
			return cmd
		}
		pairRole := "pair"
		if classicalPair {
			pairRole = "classical"
		}
		left := child("key.der", "cert.der", serverID, clientID, pairRole+"-server")
		defer left.Process.Kill()
		right := child("peer-key.der", "peer-cert.der", clientID, serverID, pairRole+"-client")
		defer right.Process.Kill()
		for round := 0; round < 6; round++ {
			must(listener.(*net.TCPListener).SetDeadline(time.Now().Add(15 * time.Second)))
			a, e := listener.Accept()
			must(e)
			b, e := listener.Accept()
			must(e)
			must(a.SetDeadline(time.Now().Add(15 * time.Second)))
			must(b.SetDeadline(time.Now().Add(15 * time.Second)))
			bytes := make(chan int64, 2)
			go func() { n, _ := io.Copy(a, b); a.(*net.TCPConn).CloseWrite(); bytes <- n }()
			go func() { n, _ := io.Copy(b, a); b.(*net.TCPConn).CloseWrite(); bytes <- n }()
			total := <-bytes
			total += <-bytes
			a.Close()
			b.Close()
			fmt.Printf("native_pair round=%d wire_bytes=%d\n", round, total)
		}
		must(left.Wait())
		must(right.Wait())
		return
	}
	args := []string{filepath.Join(dir, "key.der"), filepath.Join(dir, "cert.der"),
		filepath.Join(dir, "root.der"), strconv.Itoa(listener.Addr().(*net.TCPAddr).Port),
		tenant, serverID, clientID, os.Args[3]}
	if leafServer {
		args[7] = "leaf-server"
		args = append(args, filepath.Join(dir, "peer-issuer.der"), filepath.Join(dir, "renewed-peer-issuer.der"))
	}
	cmd := exec.Command(os.Args[1], args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	must(cmd.Start())
	defer cmd.Process.Kill()
	config := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: pool, Certificates: []tls.Certificate{client}, NextProtos: []string{"wendy-local-mesh-ble/2"}, ClientSessionCache: tls.NewLRUClientSessionCache(8)}
	fingerprint := sha256.Sum256(rootDER)
	alias := "wendy-local-mesh-ble/2\x00WCI\x01" + string(fingerprint[:16])
	if leafServer {
		alias = "wendy-local-mesh-ble/2\x00WCL\x01\x01" + string(fingerprint[:16])
	}
	config.NextProtos = []string{alias, "wendy-local-mesh-ble/2"}
	if issuedPin {
		// No known-issuer alias: the board alone decides to omit its pin.
		config.NextProtos = config.NextProtos[1:]
	}
	rounds := 6
	if rejectDowngrade {
		rounds = 3
	}
	nativeClient := role == "client" || role == "reject-client"
	if nativeClient {
		config = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{client}, ClientCAs: pool,
			ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{"wendy-local-mesh-ble/2"}}
		// Force initialization once: cloning an uninitialized Config would
		// give each test connection unrelated automatic ticket keys.
		var ticketKey [32]byte
		_, e = rand.Read(ticketKey[:])
		must(e)
		config.SetSessionTicketKeys([][32]byte{ticketKey})
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			chosen := config.Clone()
			chosen.GetConfigForClient = nil
			for _, protocol := range hello.SupportedProtos {
				if strings.HasPrefix(protocol, "wendy-local-mesh-ble/2\x00WCI\x01") {
					chosen.NextProtos = []string{protocol, "wendy-local-mesh-ble/2"}
					break
				}
			}
			return chosen, nil
		}
		{
			states := make(map[string]*tls.SessionState)
			config.WrapSession = func(_ tls.ConnectionState, state *tls.SessionState) ([]byte, error) {
				var handle [32]byte
				_, e := rand.Read(handle[:])
				if e != nil {
					return nil, e
				}
				states[string(handle[:])] = state
				return handle[:], nil
			}
			config.UnwrapSession = func(ticket []byte, _ tls.ConnectionState) (*tls.SessionState, error) {
				return states[string(ticket)], nil
			}
		}
	}
	for round := 0; round < rounds; round++ {
		must(listener.(*net.TCPListener).SetDeadline(time.Now().Add(15 * time.Second)))
		raw, e := listener.Accept()
		must(e)
		must(raw.SetDeadline(time.Now().Add(15 * time.Second)))
		roundConfig := config.Clone()
		group := tls.X25519MLKEM768
		if leafServer || rejectDowngrade && round > 0 {
			group = tls.X25519
		}
		roundConfig.CurvePreferences = []tls.CurveID{group}
		if nativeClient {
			selectConfig := roundConfig.GetConfigForClient
			roundConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				chosen, err := selectConfig(hello)
				chosen.CurvePreferences = roundConfig.CurvePreferences
				return chosen, err
			}
		}
		var conn *tls.Conn
		if nativeClient {
			conn = tls.Server(raw, roundConfig)
		} else {
			conn = tls.Client(raw, roundConfig)
		}
		must(conn.Handshake())
		if conn.ConnectionState().CurveID != group {
			panic(fmt.Sprintf("round %d negotiated %v, want %v", round, conn.ConnectionState().CurveID, group))
		}
		if leafServer && conn.ConnectionState().NegotiatedProtocol != alias {
			panic(fmt.Sprintf("round %d did not select the leaf-only ALPN", round))
		}
		// The board omits its pinned Lite Device CA: peers pin it too.
		if issuedPin && len(conn.ConnectionState().PeerCertificates) != 1 {
			panic(fmt.Sprintf("round %d: board presented %d certificates, want only its leaf", round, len(conn.ConnectionState().PeerCertificates)))
		}
		if conn.ConnectionState().DidResume != (round%2 == 1) {
			panic(fmt.Sprintf("round %d resumed=%t", round, conn.ConnectionState().DidResume))
		}
		message := make([]byte, 1)
		read, e := io.ReadFull(conn, message)
		if rejectDowngrade && round > 0 {
			if read != 0 || (e != io.EOF && !errors.Is(e, syscall.ECONNRESET)) {
				panic(fmt.Sprintf("round %d should close after rejecting X25519, got %v", round, e))
			}
			conn.Close()
			continue
		}
		must(e)
		if message[0] != 'x' {
			panic("wrong data")
		}
		_, e = conn.Write(message)
		must(e)
		fmt.Printf("round=%d resumed=%t\n", round, conn.ConnectionState().DidResume)
		conn.Close()
	}
	must(cmd.Wait())
}
