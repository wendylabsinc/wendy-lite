//go:build ignore

// Exercise the actual firmware TLS adapter against Go's independent TLS stack.
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	directory, err := os.MkdirTemp("", "lite-tls-")
	must(err)
	defer os.RemoveAll(directory)
	profile := "p256"
	if len(os.Args) > 2 {
		profile = os.Args[2]
	}
	if profile == "mixed87" {
		exerciseMixedMLDSACAs(directory)
		return
	}
	newIssuer := func() (crypto.Signer, error) {
		switch profile {
		case "p256":
			return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		case "mldsa65":
			return mldsa.GenerateKey(mldsa.MLDSA65())
		default:
			return nil, fmt.Errorf("unknown issuer profile %q", profile)
		}
	}
	rootKey, err := newIssuer()
	must(err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	// An issued anchor is not self-signed but issued by a parent that the board
	// never receives, as pki-core serves the Lite CAs. The Lite operator
	// authority always takes that form; WENDY_TEST_LITE_ANCHOR=issued gives
	// the device root the same form.
	anchor := func(template *x509.Certificate, key crypto.Signer, issued bool) []byte {
		parent, signer := template, key
		if issued {
			parentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			must(err)
			parent = &x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "undelivered Lite parent"}, NotBefore: template.NotBefore, NotAfter: template.NotAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
			parent.SubjectKeyId = []byte{1, 2, 3, 4}
			signer = parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
		must(err)
		return der
	}
	rootDER := anchor(root, rootKey, os.Getenv("WENDY_TEST_LITE_ANCHOR") == "issued")
	if parsed, err := x509.ParseCertificate(rootDER); err == nil && !bytes.Equal(parsed.RawIssuer, parsed.RawSubject) {
		fmt.Println("anchors are issued, not self-signed")
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	must(os.WriteFile(filepath.Join(directory, "root.pem"), rootPEM, 0600))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(rootPEM)
	liteRootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	liteRoot := *root
	liteRoot.Subject = pkix.Name{CommonName: "separate Lite operator authority"}
	liteRoot.MaxPathLen, liteRoot.MaxPathLenZero = 0, true
	liteRootDER := anchor(&liteRoot, liteRootKey, true)
	must(os.WriteFile(filepath.Join(directory, "lite-root.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: liteRootDER}), 0600))
	// The self-signed form of that authority (same key and subject), which
	// firmware refuses as a pin.
	selfSignedLiteRoot := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: anchor(&liteRoot, liteRootKey, false)})
	must(os.WriteFile(filepath.Join(directory, "lite-root-self-signed.pem"), selfSignedLiteRoot, 0600))
	leaf := func(name string, expiry time.Time, usages []x509.ExtKeyUsage, uri string, issuer crypto.Signer, parent *x509.Certificate, signature x509.SignatureAlgorithm) (tls.Certificate, []byte, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(err)
		u, err := url.Parse(uri)
		must(err)
		template := &x509.Certificate{SignatureAlgorithm: signature, SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages, DNSNames: []string{"localhost"}, URIs: []*url.URL{u}}
		pinnedLite := strings.Contains(name, "pinned-lite") && !strings.Contains(name, "unmarked")
		if (strings.HasPrefix(name, "lite-") && name != "lite-unmarked") || strings.Contains(name, "lite-marked") || pinnedLite {
			template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 65441, 1, 9}}
		}
		switch name {
		case "lan-device-ca":
			template.IsCA, template.BasicConstraintsValid = true, true
			template.KeyUsage |= x509.KeyUsageCertSign
		case "lan-device-duplicate-uri":
			template.URIs = []*url.URL{u, u}
		case "lan-device-extra-uri":
			other, err := url.Parse("spiffe://wendy.sh/tenant/2558fd76-afc7-466e-9613-6b715296a526/operator/user")
			must(err)
			template.URIs = []*url.URL{u, other}
		case "lan-device-missing-uri":
			template.URIs = nil
		case "lan-device-future":
			template.NotBefore = time.Now().Add(time.Minute)
		case "lan-clock-future":
			template.NotBefore = time.Now().Add(-5 * time.Minute)
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), issuer)
		must(err)
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		must(err)
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, raw, certPEM
	}
	tenant := "spiffe://wendy.sh/tenant/2558fd76-afc7-466e-9613-6b715296a526/"
	_, keyDER, serverPEM := leaf("device", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, tenant+"device/00000000-0000-4000-8000-000000000004", rootKey, root, 0)
	must(os.WriteFile(filepath.Join(directory, "key.der"), keyDER, 0600))
	must(os.WriteFile(filepath.Join(directory, "server.pem"), serverPEM, 0600))
	cases := []string{"valid", "wrong-tenant", "wrong-role", "wrong-eku", "expired", "untrusted", "no-client", "tls12", "truncate", "extra", "intermediate", "intermediate-key-usage", "intermediate-not-ca", "intermediate-path-length", "intermediate-expired", "intermediate-sha1", "relay-valid", "relay-operator-expiry", "relay-device-expiry", "relay-wrong-key", "relay-old", "relay-wlg2", "relay-truncated", "relay-expired", "relay-issued-ahead", "relay-issued-future", "relay-long-presentation", "relay-device-client",
		"lan-operator", "lan-lite-marked-operator", "lan-lite-marked-operator-extra-eku", "lan-device", "lan-device-wrong-tenant", "lan-device-wrong-eku", "lan-device-missing-eku",
		"lan-device-ca", "lan-device-duplicate-uri", "lan-device-extra-uri", "lan-device-missing-uri",
		"lan-device-expired", "lan-device-future", "lan-device-untrusted", "lan-device-tampered", "lan-no-client",
		"lan-clock-valid", "lan-clock-expired", "lan-clock-future",
		"lite-valid", "lite-self-signed-authority", "lite-wrong-role", "lite-wrong-tenant", "lite-unmarked", "lite-extra-eku", "lite-untrusted", "lite-primary-operator", "lite-lan-device",
		"stream-valid", "stream-lite-marked-operator", "stream-lite-marked-operator-extra-eku", "stream-wrong-tenant", "stream-device", "stream-no-client", "stream-expired", "stream-untrusted", "stream-tls12", "stream-timeout",
		// LAN and BLE also trust the pinned Lite Operator Authority. Its chain
		// selects the Lite leaf profile; a device-root chain keeps the primary one.
		"lan-pinned-lite-operator", "lan-pinned-lite-unmarked", "lan-pinned-lite-extra-eku", "lan-pinned-lite-device",
		"lan-pinned-lite-wrong-tenant", "lan-pinned-lite-no-pin", "lan-pinned-operator", "lan-pinned-device",
		"lan-pinned-root-lite-marked", "lan-pinned-lite-self-signed-authority", "stream-pinned-lite-operator", "stream-pinned-lite-unmarked"}
	if os.Getenv("WENDY_TLS_OWNED_ONLY") != "" { cases = nil }
	for _, name := range cases {
		lanClock := strings.HasPrefix(name, "lan-clock-")
		expiry := time.Now().Add(time.Hour)
		usages := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		uri := tenant + "operator/11111111-1111-4111-8111-111111111111"
		issuer := rootKey
		if strings.HasPrefix(name, "lan-device") || lanClock || name == "relay-device-client" || name == "lan-pinned-device" || name == "lan-pinned-lite-device" {
			uri = tenant + "device/consumer-agent"
		}
		parent := root
		if (strings.HasPrefix(name, "lite-") && name != "lite-primary-operator") || strings.Contains(name, "pinned-lite") {
			issuer, parent = liteRootKey, &liteRoot
		}
		var chain [][]byte
		if strings.HasPrefix(name, "intermediate") {
			levels := 1
			if name == "intermediate-path-length" {
				levels = 2
			}
			for level := 0; level < levels; level++ {
				caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				must(e)
				ca := &x509.Certificate{SerialNumber: big.NewInt(int64(100 + level)), Subject: pkix.Name{CommonName: fmt.Sprintf("intermediate %d", level)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: name != "intermediate-not-ca", BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: 0, MaxPathLenZero: true}
				if name == "intermediate-key-usage" {
					ca.KeyUsage = x509.KeyUsageDigitalSignature
				}
				if !ca.IsCA {
					ca.MaxPathLen = -1
					ca.MaxPathLenZero = false
				}
				if name == "intermediate-expired" {
					ca.NotAfter = time.Now().Add(-time.Minute)
				}
				der, e := x509.CreateCertificate(rand.Reader, ca, parent, caKey.Public(), issuer)
				must(e)
				chain = append([][]byte{der}, chain...)
				parent, issuer = ca, caKey
			}
		}
		switch name {
		case "relay-operator-expiry":
			expiry = time.Now().Add(90 * time.Second)
		case "expired", "lan-device-expired", "stream-expired":
			expiry = time.Now().Add(-time.Minute)
		case "lan-clock-expired":
			expiry = time.Now().Add(5 * time.Minute)
		case "wrong-tenant", "lan-device-wrong-tenant", "lite-wrong-tenant", "stream-wrong-tenant", "lan-pinned-lite-wrong-tenant":
			uri = strings.Replace(uri, "2558fd76", "3558fd76", 1)
		case "wrong-role", "lite-wrong-role", "lite-lan-device", "stream-device":
			uri = tenant + "device/00000000-0000-4000-8000-000000000004"
		case "wrong-eku", "lan-device-wrong-eku":
			usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		case "lan-device-missing-eku":
			usages = nil
		case "lite-extra-eku", "lan-lite-marked-operator-extra-eku", "stream-lite-marked-operator-extra-eku", "lan-pinned-lite-extra-eku":
			usages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
		case "untrusted", "lan-device-untrusted", "lite-untrusted", "stream-untrusted":
			issuer, err = newIssuer()
			must(err)
		}
		var signature x509.SignatureAlgorithm
		if name == "intermediate-sha1" {
			signature = x509.ECDSAWithSHA1
		}
		cert, _, _ := leaf(name, expiry, usages, uri, issuer, parent, signature)
		if name == "lan-device-tampered" {
			cert.Certificate[0][len(cert.Certificate[0])-1] ^= 1
		}
		cert.Certificate = append(cert.Certificate, chain...)
		mode := "reject"
		if name == "valid" || name == "intermediate" || name == "truncate" || name == "extra" {
			mode = name
			if name == "intermediate" {
				mode = "valid"
			}
		}
		if name == "lan-device" || name == "lan-clock-valid" {
			mode = "valid-device"
		}
		if name == "lan-operator" {
			mode = "valid"
		}
		if name == "lite-valid" || name == "stream-valid" {
			mode = "valid"
		}
		switch name {
		case "lan-pinned-lite-operator", "lan-pinned-operator", "stream-pinned-lite-operator":
			mode = "valid"
		case "lan-pinned-device":
			mode = "valid-device"
		}
		args := []string{filepath.Join(directory, "key.der"), filepath.Join(directory, "server.pem"), filepath.Join(directory, "root.pem"), mode}
		var grant []byte
		if lanClock {
			args[3] = name
		} else if strings.HasPrefix(name, "lan-") {
			args[3] = "lan-" + mode
		}
		if strings.HasPrefix(name, "lite-") {
			args[2], args[3] = filepath.Join(directory, "lite-root.pem"), "lite-"+mode
			if name == "lite-lan-device" {
				args[2], args[3] = filepath.Join(directory, "root.pem"), "lan-reject"
			}
			if name == "lite-self-signed-authority" {
				args[2] = filepath.Join(directory, "lite-root-self-signed.pem")
			}
		}
		stream := strings.HasPrefix(name, "stream-")
		if stream {
			args[3] = "stream-" + mode
			if name == "stream-timeout" {
				args[3] = "stream-timeout"
			}
		}
		relay := strings.HasPrefix(name, "relay-") && name != "relay-device-client"
		if relay {
			mode = "relay-reject"
			if name == "relay-valid" || name == "relay-operator-expiry" || name == "relay-device-expiry" || name == "relay-issued-ahead" {
				mode = "relay"
			}
			args[3] = mode
			signer, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			must(e)
			issued := time.Now().Unix()
			if name == "relay-expired" {
				issued -= 120
			}
			// The device tolerates a clock up to 60 seconds behind the issuer's.
			if name == "relay-issued-ahead" {
				issued += 30
			}
			if name == "relay-issued-future" {
				issued += 65
			}
			presentBy := issued + 60
			if name == "relay-long-presentation" {
				presentBy = issued + 61
			}
			// WLG3 is the only accepted layout; relay-wlg2 is a correctly
			// signed record of the retired layout with its asset UUID.
			magic, ids := "WLG3", 2
			if name == "relay-wlg2" {
				magic, ids = "WLG2", 3
			}
			grant = append([]byte(magic), 4)
			grant = append(grant, []byte("test")...)
			grant = binary.BigEndian.AppendUint64(grant, uint64(issued))
			grant = binary.BigEndian.AppendUint64(grant, uint64(presentBy))
			var session [16]byte
			_, e = rand.Read(session[:])
			must(e)
			grant = append(grant, session[:]...)
			// jti and correlation ID (plus the asset ID for WLG2).
			for range ids {
				id := make([]byte, 16)
				_, e = rand.Read(id)
				must(e)
				grant = append(grant, id...)
			}
			deviceHash := sha256.Sum256([]byte(tenant + "device/00000000-0000-4000-8000-000000000004"))
			operatorHash := sha256.Sum256([]byte(uri))
			publicKey := cert.PrivateKey.(crypto.Signer).Public()
			if name == "relay-wrong-key" {
				other, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				must(e)
				publicKey = other.Public() // Same authenticated URI, different bound key.
			}
			spki, e := x509.MarshalPKIXPublicKey(publicKey)
			must(e)
			spkiHash := sha256.Sum256(spki)
			for _, h := range [][32]byte{deviceHash, operatorHash, spkiHash, sha256.Sum256([]byte("principal")), sha256.Sum256([]byte("attestation"))} {
				grant = append(grant, h[:]...)
			}
			if name == "relay-old" {
				grant = grant[:149+4]
			}
			digest := sha256.Sum256(grant)
			r, ss, e := ecdsa.Sign(rand.Reader, signer, digest[:])
			must(e)
			sig := make([]byte, 64)
			r.FillBytes(sig[:32])
			ss.FillBytes(sig[32:])
			grant = append(grant, sig...)
			grantHash := sha256.Sum256(grant)
			trust := elliptic.Marshal(elliptic.P256(), signer.X, signer.Y)
			trust = append(trust, session[:]...)
			trust = append(trust, grantHash[:]...)
			trust = append(trust, deviceHash[:]...)
			trustPath := filepath.Join(directory, "trust.bin")
			must(os.WriteFile(trustPath, trust, 0600))
			deviceExpiry := time.Now().Add(time.Hour).Unix()
			if name == "relay-device-expiry" {
				deviceExpiry = time.Now().Add(120 * time.Second).Unix()
			}
			sessionExpiry := min(issued+1800, time.Now().Unix()+1800, expiry.Unix(), deviceExpiry)
			args = append(args, trustPath, fmt.Sprint(deviceExpiry), fmt.Sprint(sessionExpiry))
			if name == "relay-truncated" {
				grant = grant[:len(grant)-1]
			}
		}
		cmd := exec.Command(os.Args[1], args...)
		cmd.Stderr = os.Stderr
		if strings.Contains(name, "-pinned-") && name != "lan-pinned-lite-no-pin" {
			pin := "lite-root.pem"
			if strings.Contains(name, "self-signed-authority") {
				pin = "lite-root-self-signed.pem"
			}
			cmd.Env = append(os.Environ(), "WENDY_TLS_LITE_AUTHORITY="+filepath.Join(directory, pin))
		}
		stdout, err := cmd.StdoutPipe()
		must(err)
		must(cmd.Start())
		line, err := bufio.NewReader(stdout).ReadString('\n')
		must(err)
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strings.TrimSpace(line), 3*time.Second)
		must(err)
		must(conn.SetDeadline(time.Now().Add(4 * time.Second)))
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "localhost", Certificates: []tls.Certificate{cert}}
		if name == "no-client" || name == "lan-no-client" || name == "stream-no-client" {
			cfg.Certificates = nil
		}
		if name == "tls12" || name == "stream-tls12" {
			cfg.MinVersion = tls.VersionTLS12
			cfg.MaxVersion = tls.VersionTLS12
		}
		client := tls.Client(conn, cfg)
		handshake := client.Handshake()
		if mode != "reject" {
			must(handshake)
			if relay {
				_, err = client.Write(grant)
				must(err)
				if name == "relay-truncated" || name == "relay-old" {
					must(client.CloseWrite())
				}
				var ack [4]byte
				_, err = io.ReadFull(client, ack[:])
				if mode == "relay" {
					must(err)
					if string(ack[:]) != "WLA2" {
						panic("invalid grant ack")
					}
				} else if err == nil {
					panic("invalid relay grant accepted")
				}
			} else if stream {
				_, err = client.Write([]byte("hello"))
				must(err)
				var response [5]byte
				_, err = io.ReadFull(client, response[:])
				must(err)
				if string(response[:]) != "world" {
					panic("invalid stream application data")
				}
			} else {
				switch name {
				case "truncate":
					conn.Close()
				case "extra":
					_, err = client.Write([]byte("unexpected"))
					must(err)
				default:
					must(client.CloseWrite())
					var b [1]byte
					_, err = client.Read(b[:])
					if err != io.EOF {
						panic(fmt.Sprintf("expected close_notify, got %v", err))
					}
					must(conn.SetDeadline(time.Now().Add(4 * time.Second)))
					_, err = conn.Write([]byte("raw"))
					must(err)
				}
			}
		}
		if mode == "reject" {
			if handshake == nil {
				var b [1]byte
				_, _ = client.Read(b[:])
			}
		}
		conn.Close()
		if err = cmd.Wait(); err != nil {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		fmt.Println("PASS", profile, name)
	}
	if profile == "mldsa65" && os.Getenv("WENDY_TLS_OWNED_ONLY") == "" {
		exerciseMixedMLDSACAs(directory)
	}

	// Exercise the firmware's outbound role. Three ML-DSA-65 intermediates
	// cross the TLS record boundary, with a P-256 device key.
	issuer, parent := rootKey, root
	chain := [][]byte{rootDER}
	for level := range 3 {
		caKey, e := newIssuer()
		must(e)
		ca := &x509.Certificate{SerialNumber: big.NewInt(int64(200 + level)), Subject: pkix.Name{CommonName: fmt.Sprintf("outbound intermediate %d", level)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, e := x509.CreateCertificate(rand.Reader, ca, parent, caKey.Public(), issuer)
		must(e)
		chain = append([][]byte{der}, chain...)
		parent, issuer = ca, caKey
	}
	device, deviceKey, devicePEM := leaf("outbound device", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, tenant+"device/00000000-0000-4000-8000-000000000004", issuer, parent, 0)
	chain = append(device.Certificate, chain...)
	chainBytes := 0
	for index, der := range chain {
		chainBytes += len(der)
		if index > 0 {
			devicePEM = append(devicePEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
	}
	if profile != "p256" && chainBytes <= 16384 {
		panic("outbound ML-DSA fixture must exceed one TLS record")
	}
	must(os.WriteFile(filepath.Join(directory, "outbound-key.der"), deviceKey, 0600))
	must(os.WriteFile(filepath.Join(directory, "outbound-device.pem"), devicePEM, 0600))

	// The broker's HTTPS identity is independent of the device enrollment CA.
	// A P-384 issuer also covers the public server-chain verification path.
	serverCAKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(err)
	serverCA := &x509.Certificate{SerialNumber: big.NewInt(300), Subject: pkix.Name{CommonName: "outbound server CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	serverCADER, err := x509.CreateCertificate(rand.Reader, serverCA, serverCA, serverCAKey.Public(), serverCAKey)
	must(err)
	must(os.WriteFile(filepath.Join(directory, "outbound-root.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCADER}), 0600))
	broker, _, _ := leaf("localhost", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, tenant+"device/broker-test", serverCAKey, serverCA, 0)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer listener.Close()
	must(listener.SetDeadline(time.Now().Add(10 * time.Second)))
	cmd := exec.Command(os.Args[1], filepath.Join(directory, "outbound-key.der"), filepath.Join(directory, "outbound-device.pem"), filepath.Join(directory, "outbound-root.pem"), "connect", fmt.Sprint(listener.Addr().(*net.TCPAddr).Port))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	must(cmd.Start())
	defer cmd.Process.Kill()
	raw, err := listener.Accept()
	must(err)
	defer raw.Close()
	must(raw.SetDeadline(time.Now().Add(10 * time.Second)))
	if len(os.Args) > 3 && os.Args[3] == "slow-uplink" {
		must(raw.SetDeadline(time.Now().Add(30 * time.Second)))
		time.Sleep(16 * time.Second)
	}
	server := tls.Server(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{broker}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		// Keep default session tickets enabled. The firmware must not negotiate
		// unused PSK resumption and then reject a fragmented post-handshake ticket.
	})
	must(server.Handshake())
	state := server.ConnectionState()
	if len(state.PeerCertificates) != len(chain) || len(state.VerifiedChains) == 0 {
		panic("outbound client chain was not authenticated")
	}
	var hello [5]byte
	_, err = io.ReadFull(server, hello[:])
	must(err)
	if string(hello[:]) != "hello" {
		panic("invalid outbound application data")
	}
	_, err = server.Write([]byte("world"))
	must(err)
	must(cmd.Wait())
	fmt.Printf("PASS %s outbound-short-writes chain_bytes=%d certificates=%d cipher=%s\n", profile, chainBytes, len(chain), tls.CipherSuiteName(state.CipherSuite))
	operator, operatorKey, operatorPEM := leaf("large-chain operator", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, tenant+"operator/11111111-1111-4111-8111-111111111111", rootKey, root, 0)
	exerciseLargeServerStream(directory, profile, pool, operator, chainBytes, len(chain))
	liteOperator, _, _ := leaf("pinned-lite operator", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, tenant+"operator/11111111-1111-4111-8111-111111111111", liteRootKey, &liteRoot, 0)
	exercisePinnedLiteStream(directory, profile, pool, liteOperator, "pinned-lite-operator", true)
	unmarked, _, _ := leaf("pinned-lite-unmarked operator", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, tenant+"operator/11111111-1111-4111-8111-111111111111", liteRootKey, &liteRoot, 0)
	exercisePinnedLiteStream(directory, profile, pool, unmarked, "pinned-lite-unmarked", false)
	// The variant that pre-trims the source would strip the Lite CA itself.
	if os.Getenv("WENDY_TLS_OWNED_STREAM") != "" && os.Getenv("WENDY_TLS_SOURCE_ROOT_OMITTED") == "" && profile == "p256" {
		exerciseLiteDeviceTrim(directory, rootPEM, operator)
	}
	if os.Getenv("WENDY_TLS_OWNED_ONLY") != "" { return }
	if profile == "mldsa65" {
		must(os.WriteFile(filepath.Join(directory, "operator-key.der"), operatorKey, 0600))
		must(os.WriteFile(filepath.Join(directory, "operator-chain.pem"), append(operatorPEM, rootPEM...), 0600))
		exerciseRecordFragmentedPeer(directory)
		exerciseTruncatedOutboundCertificate(directory, broker, pool)
		largeOperator, _, _ := leaf("oversized operator", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, tenant+"operator/11111111-1111-4111-8111-111111111111", issuer, parent, 0)
		largeOperator.Certificate = append(largeOperator.Certificate, chain[1:]...)
		// Repeating the trusted root preserves a valid certification path but
		// forces the Certificate message over the bounded reassembly buffer.
		for size := chainBytes; size <= 32768; size += len(rootDER) {
			largeOperator.Certificate = append(largeOperator.Certificate, rootDER)
		}
		exerciseOversizedIncomingCertificate(directory, pool, largeOperator)
	}
	if profile == "p256" {
		exerciseEnrollmentHTTP(directory, broker, pool)
	}
}

func exerciseRecordFragmentedPeer(directory string) {
	server := exec.Command(os.Args[1], filepath.Join(directory, "key.der"), filepath.Join(directory, "server.pem"), filepath.Join(directory, "root.pem"), "stream-valid")
	server.Stderr = os.Stderr
	stdout, err := server.StdoutPipe()
	must(err)
	must(server.Start())
	defer server.Process.Kill()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	must(err)
	client := exec.Command(os.Args[1], filepath.Join(directory, "operator-key.der"), filepath.Join(directory, "operator-chain.pem"), filepath.Join(directory, "root.pem"), "fragment-client", strings.TrimSpace(line))
	client.Stdout, client.Stderr = os.Stdout, os.Stderr
	must(client.Run())
	must(server.Wait())
	fmt.Println("PASS mldsa65 incoming-512-byte-records")
}

// Enrollment CAs use 87 at the root/customer tiers and 65 at the tenant and
// identity tiers. Exercise that complete chain with a P-256 device and a real
// ML-DSA-65 operator CertificateVerify, rather than only P-256 operator keys.
func exerciseMixedMLDSACAs(directory string) {
	newKey := func(params mldsa.Parameters) *mldsa.PrivateKey {
		key, err := mldsa.GenerateKey(params)
		must(err)
		return key
	}
	rootKey := newKey(mldsa.MLDSA87())
	newCA := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	root := newCA(500, "mixed ML-DSA-87 root")
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
	must(err)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	rootPath := filepath.Join(directory, "mixed-root.pem")
	must(os.WriteFile(rootPath, rootPEM, 0600))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(rootPEM)
	parent, issuer := root, rootKey
	var chain [][]byte
	for index, params := range []mldsa.Parameters{mldsa.MLDSA87(), mldsa.MLDSA65(), mldsa.MLDSA65()} {
		key := newKey(params)
		ca := newCA(int64(501+index), fmt.Sprintf("mixed intermediate %d", index))
		der, err := x509.CreateCertificate(rand.Reader, ca, parent, key.Public(), issuer)
		must(err)
		chain = append([][]byte{der}, chain...)
		parent, issuer = ca, key
	}
	makeLeaf := func(key crypto.Signer, role string) tls.Certificate {
		uri, err := url.Parse("spiffe://wendy.sh/tenant/2558fd76-afc7-466e-9613-6b715296a526/" + role + "/mixed-test")
		must(err)
		template := &x509.Certificate{SerialNumber: big.NewInt(510), Subject: pkix.Name{CommonName: "mixed " + role}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, DNSNames: []string{"localhost"}, URIs: []*url.URL{uri}}
		if role == "device" {
			template.ExtKeyUsage = append(template.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), issuer)
		must(err)
		return tls.Certificate{Certificate: append([][]byte{der}, chain...), PrivateKey: key}
	}
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	device := makeLeaf(deviceKey, "device")
	deviceKeyDER, err := x509.MarshalPKCS8PrivateKey(deviceKey)
	must(err)
	keyPath, serverPath := filepath.Join(directory, "mixed-device-key.der"), filepath.Join(directory, "mixed-device.pem")
	must(os.WriteFile(keyPath, deviceKeyDER, 0600))
	var serverPEM []byte
	for _, der := range device.Certificate {
		serverPEM = append(serverPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	must(os.WriteFile(serverPath, serverPEM, 0600))
	for _, name := range []string{"valid-65-operator", "tampered-87-intermediate", "tampered-87-issuer-signature", "reject-87-operator", "reject-44-operator"} {
		params := mldsa.MLDSA65()
		if name == "reject-87-operator" {
			params = mldsa.MLDSA87()
		}
		if name == "reject-44-operator" {
			params = mldsa.MLDSA44()
		}
		operator := makeLeaf(newKey(params), "operator")
		if name == "tampered-87-intermediate" || name == "tampered-87-issuer-signature" {
			index := 3 // Customer CA signed by the ML-DSA-87 root.
			if name == "tampered-87-issuer-signature" {
				index = 2 // Tenant CA signed by the ML-DSA-87 customer CA.
			}
			operator.Certificate[index] = append([]byte{}, operator.Certificate[index]...)
			operator.Certificate[index][len(operator.Certificate[index])-1] ^= 1
		}
		chainBytes := 0
		for _, der := range operator.Certificate {
			chainBytes += len(der)
		}
		if chainBytes <= 16384 {
			panic("complete mixed CA operator chain must cross the 16 KiB TLS record boundary")
		}
		mode := "stream-reject"
		if name == "valid-65-operator" {
			mode = "stream-valid"
		}
		command := exec.Command(os.Args[1], keyPath, serverPath, rootPath, mode)
		command.Stderr = os.Stderr
		stdout, err := command.StdoutPipe()
		must(err)
		must(command.Start())
		line, err := bufio.NewReader(stdout).ReadString('\n')
		must(err)
		raw, err := net.DialTimeout("tcp", "127.0.0.1:"+strings.TrimSpace(line), 3*time.Second)
		must(err)
		must(raw.SetDeadline(time.Now().Add(10 * time.Second)))
		requested := false
		client := tls.Client(raw, &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			RootCAs: pool, ServerName: "localhost",
			GetClientCertificate: func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				requested = true
				found65 := false
				for _, algorithm := range request.SignatureSchemes {
					if algorithm == tls.MLDSA44 || algorithm == tls.MLDSA87 {
						return nil, fmt.Errorf("firmware advertised unsupported CertificateVerify algorithm %v", algorithm)
					}
					found65 = found65 || algorithm == tls.MLDSA65
				}
				if !found65 {
					return nil, fmt.Errorf("firmware did not advertise ML-DSA-65 CertificateVerify")
				}
				return &operator, nil
			},
		})
		handshake := client.Handshake()
		if mode == "stream-valid" {
			must(handshake)
			_, err = client.Write([]byte("hello"))
			must(err)
			var reply [5]byte
			_, err = io.ReadFull(client, reply[:])
			must(err)
			if string(reply[:]) != "world" || !requested {
				panic("mixed CA chain did not authenticate and exchange application data")
			}
		} else if handshake == nil {
			var reply [1]byte
			if _, err = client.Read(reply[:]); err == nil {
				panic("invalid mixed CA operator was accepted")
			}
		}
		raw.Close()
		must(command.Wait())
		if !requested {
			panic("mixed CA test failed before reaching client certificate authentication")
		}
		fmt.Printf("PASS mixed87 %s operator_chain_bytes=%d\n", name, chainBytes)
	}
}

// Incoming Certificate reassembly remains bounded even when every certificate
// is valid and the TLS records themselves respect the 16 KiB record limit.
func exerciseOversizedIncomingCertificate(directory string, roots *x509.CertPool, operator tls.Certificate) {
	chainBytes := 0
	for _, cert := range operator.Certificate {
		chainBytes += len(cert)
	}
	if chainBytes <= 32768 {
		panic("oversized peer fixture must exceed the incoming handshake buffer")
	}
	command := exec.Command(os.Args[1], filepath.Join(directory, "key.der"), filepath.Join(directory, "server.pem"), filepath.Join(directory, "root.pem"), "stream-reject")
	command.Stderr = os.Stderr
	stdout, err := command.StdoutPipe()
	must(err)
	must(command.Start())
	defer command.Process.Kill()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	must(err)
	raw, err := net.DialTimeout("tcp", "127.0.0.1:"+strings.TrimSpace(line), 3*time.Second)
	must(err)
	defer raw.Close()
	must(raw.SetDeadline(time.Now().Add(4 * time.Second)))
	client := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{operator},
	})
	if client.Handshake() == nil {
		var reply [1]byte
		if _, err = client.Read(reply[:]); err == nil {
			panic("oversized incoming Certificate was accepted")
		}
	}
	must(command.Wait())
	fmt.Printf("PASS mldsa65 incoming-oversized-certificate chain_bytes=%d\n", chainBytes)
}

func exerciseTruncatedOutboundCertificate(directory string, broker tls.Certificate, roots *x509.CertPool) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer listener.Close()
	must(listener.SetDeadline(time.Now().Add(10 * time.Second)))
	command := exec.Command(os.Args[1], filepath.Join(directory, "outbound-key.der"), filepath.Join(directory, "outbound-device.pem"), filepath.Join(directory, "outbound-root.pem"), "connect-truncated", fmt.Sprint(listener.Addr().(*net.TCPAddr).Port))
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	must(command.Start())
	defer command.Process.Kill()
	raw, err := listener.Accept()
	must(err)
	defer raw.Close()
	must(raw.SetDeadline(time.Now().Add(10 * time.Second)))
	server := tls.Server(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{broker}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	})
	err = server.Handshake()
	state := server.ConnectionState()
	if err == nil || state.HandshakeComplete || len(state.VerifiedChains) != 0 {
		panic("truncated fragmented Certificate was authenticated")
	}
	must(command.Wait())
	fmt.Println("PASS mldsa65 outbound-truncated-certificate")
}

// Exercise the same multi-record Certificate writer in the server role over
// callbacks that fragment reads/writes and return both WANT directions.
func exerciseLargeServerStream(directory, profile string, roots *x509.CertPool, operator tls.Certificate, chainBytes, chainLength int) {
	command := exec.Command(os.Args[1], filepath.Join(directory, "outbound-key.der"), filepath.Join(directory, "outbound-device.pem"), filepath.Join(directory, "root.pem"), "stream-valid")
	command.Stderr = os.Stderr
	stdout, err := command.StdoutPipe()
	must(err)
	must(command.Start())
	defer command.Process.Kill()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	must(err)
	raw, err := net.DialTimeout("tcp", "127.0.0.1:"+strings.TrimSpace(line), 3*time.Second)
	must(err)
	defer raw.Close()
	must(raw.SetDeadline(time.Now().Add(4 * time.Second)))
	client := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{operator},
	})
	must(client.Handshake())
	state := client.ConnectionState()
	if os.Getenv("WENDY_TLS_OWNED_STREAM") != "" { chainLength-- } // independently pinned root
	if len(state.PeerCertificates) != chainLength || len(state.VerifiedChains) == 0 {
		panic("stream server chain was not authenticated")
	}
	_, err = client.Write([]byte("hello"))
	must(err)
	var reply [5]byte
	_, err = io.ReadFull(client, reply[:])
	must(err)
	if string(reply[:]) != "world" {
		panic("invalid large-chain stream application data")
	}
	must(command.Wait())
	fmt.Printf("PASS %s server-stream-short-writes chain_bytes=%d certificates=%d\n", profile, chainBytes, chainLength)
}

// A board whose chain is leaf + the issued Lite Device CA (X-Wendy-Lite-Anchor)
// and whose trust pins that CA. On the owned LAN stream path only the trim decides
// what is presented: the operator, which pins the Lite Device CA too, must
// receive the leaf alone.
func exerciseLiteDeviceTrim(directory string, rootPEM []byte, operator tls.Certificate) {
	const tenant = "2558fd76-afc7-466e-9613-6b715296a526"
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(err)
		return key
	}
	liteKey, parentKey, leafKey := newKey(), newKey(), newKey()
	ca := &x509.Certificate{SerialNumber: big.NewInt(40), Subject: pkix.Name{CommonName: tenant + " Lite Device CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxPathLenZero: true, SignatureAlgorithm: x509.ECDSAWithSHA256}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: tenant + " Lite Parent CA"}, SubjectKeyId: []byte{1, 2, 3, 4}}
	issuedDER, err := x509.CreateCertificate(rand.Reader, ca, parent, liteKey.Public(), parentKey)
	must(err)
	pinDER := issuedDER
	issued, err := x509.ParseCertificate(issuedDER)
	must(err)
	uri, err := url.Parse("spiffe://wendy.sh/tenant/" + tenant + "/device/00000000-0000-4000-8000-000000000004")
	must(err)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(41),
		Subject: pkix.Name{CommonName: "Lite device"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, URIs: []*url.URL{uri}, SignatureAlgorithm: x509.ECDSAWithSHA256}, issued, leafKey.Public(), liteKey)
	must(err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	must(err)
	encode := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
	paths := map[string][]byte{"lite-trim-key.der": keyDER, "lite-trim-chain.pem": append(encode(leafDER), encode(issuedDER)...),
		"lite-trim-roots.pem": append(append([]byte{}, rootPEM...), encode(pinDER)...)}
	for name, data := range paths {
		must(os.WriteFile(filepath.Join(directory, name), data, 0600))
	}
	command := exec.Command(os.Args[1], filepath.Join(directory, "lite-trim-key.der"), filepath.Join(directory, "lite-trim-chain.pem"), filepath.Join(directory, "lite-trim-roots.pem"), "stream-valid")
	command.Env = append(os.Environ(), "WENDY_TLS_LITE_TRIM=1")
	command.Stderr = os.Stderr
	stdout, err := command.StdoutPipe()
	must(err)
	must(command.Start())
	defer command.Process.Kill()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	must(err)
	raw, err := net.DialTimeout("tcp", "127.0.0.1:"+strings.TrimSpace(line), 3*time.Second)
	must(err)
	defer raw.Close()
	must(raw.SetDeadline(time.Now().Add(4 * time.Second)))
	pins := x509.NewCertPool()
	pinned, err := x509.ParseCertificate(pinDER)
	must(err)
	pins.AddCert(pinned)
	client := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: pins, ServerName: "localhost", Certificates: []tls.Certificate{operator}})
	must(client.Handshake())
	if state := client.ConnectionState(); len(state.PeerCertificates) != 1 || len(state.VerifiedChains) == 0 {
		panic(fmt.Sprintf("issued Lite pin: board presented %d certificates, want only its leaf", len(state.PeerCertificates)))
	}
	_, err = client.Write([]byte("hello"))
	must(err)
	var reply [5]byte
	_, err = io.ReadFull(client, reply[:])
	must(err)
	must(command.Wait())
	fmt.Printf("PASS p256 lite-device-trim-issued-pin\n")
}

// The same large-chain stream server, also on the owned DER path when
// WENDY_TLS_OWNED_STREAM is set, with the pinned Lite Operator Authority.
func exercisePinnedLiteStream(directory, profile string, roots *x509.CertPool, operator tls.Certificate, name string, valid bool) {
	mode := "stream-reject"
	if valid {
		mode = "stream-valid"
	}
	command := exec.Command(os.Args[1], filepath.Join(directory, "outbound-key.der"), filepath.Join(directory, "outbound-device.pem"), filepath.Join(directory, "root.pem"), mode)
	command.Env = append(os.Environ(), "WENDY_TLS_LITE_AUTHORITY="+filepath.Join(directory, "lite-root.pem"))
	command.Stderr = os.Stderr
	stdout, err := command.StdoutPipe()
	must(err)
	must(command.Start())
	defer command.Process.Kill()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	must(err)
	raw, err := net.DialTimeout("tcp", "127.0.0.1:"+strings.TrimSpace(line), 3*time.Second)
	must(err)
	defer raw.Close()
	must(raw.SetDeadline(time.Now().Add(4 * time.Second)))
	client := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{operator},
	})
	handshake := client.Handshake()
	if valid {
		must(handshake)
		_, err = client.Write([]byte("hello"))
		must(err)
		var reply [5]byte
		_, err = io.ReadFull(client, reply[:])
		must(err)
		if string(reply[:]) != "world" {
			panic("invalid pinned Lite stream application data")
		}
	} else if handshake == nil {
		var b [1]byte
		_, _ = client.Read(b[:])
	}
	raw.Close()
	if err = command.Wait(); err != nil {
		panic(fmt.Sprintf("stream-%s: %v", name, err))
	}
	fmt.Println("PASS", profile, "large-stream-"+name)
}

func exerciseEnrollmentHTTP(directory string, broker tls.Certificate, deviceRoots *x509.CertPool) {
	const headerName = "X-Wendy-Lite-Operator-Authority"
	const authority = "dGVzdC1saXRlLWF1dGhvcml0eQ=="
	for _, tc := range []struct {
		name, header, expected, est                 string
		renew, reject, truncate, untrusted, chunked bool
		status, body                                int
	}{
		{name: "fragmented mixed-case header", header: "x-WeNdY-LiTe-OpErAtOr-AuThOrItY: " + authority + "\r\n", expected: authority},
		{name: "renewal header", header: headerName + ": " + authority + "\r\n", expected: authority, renew: true},
		// The X-Wendy-Lite-Anchor ack is informational; any value keeps the authority.
		{name: "issued anchor ack", header: "X-Wendy-Lite-Anchor: issued\r\n" + headerName + ": " + authority + "\r\n", expected: authority},
		{name: "renewal anchor ack", header: headerName + ": " + authority + "\r\nx-wendy-lite-anchor: issued\r\n", expected: authority, renew: true},
		{name: "unknown anchor ack", header: "X-Wendy-Lite-Anchor: " + strings.Repeat("issued", 20) + "\r\n" + headerName + ": " + authority + "\r\n", expected: authority},
		// EST requests: only the Lite cacerts request carries the selector.
		{name: "Lite EST selector", est: "lite", status: 404, reject: true},
		{name: "regular EST selector", est: "regular", status: 404, reject: true},
		{name: "missing header"},
		{name: "maximum header", header: headerName + ": " + strings.Repeat("A", 4096) + "\r\n", expected: strings.Repeat("A", 4096)},
		{name: "oversized header", header: headerName + ": " + strings.Repeat("A", 4097) + "\r\n", reject: true},
		{name: "duplicate header", header: headerName + ": " + authority + "\r\n" + strings.ToLower(headerName) + ": " + authority + "\r\n", reject: true},
		{name: "empty header", header: headerName + ":\r\n", reject: true},
		{name: "failed issuance", header: headerName + ": " + authority + "\r\n", status: 403, reject: true},
		{name: "truncated issuance", header: headerName + ": " + authority + "\r\n", truncate: true, reject: true},
		{name: "untrusted HTTPS", header: headerName + ": " + authority + "\r\n", untrusted: true, reject: true},
		// Bodies up to the 64 KiB limit, sized by Content-Length or kept in 4 KiB segments.
		{name: "large body", body: 40000},
		{name: "maximum body", body: 65536},
		{name: "oversized body", body: 65537, reject: true},
		{name: "small chunked body", body: 2, chunked: true},
		{name: "segment-sized chunked body", body: 8192, chunked: true},
		{name: "large chunked body", body: 40000, chunked: true},
		{name: "maximum chunked body", body: 65536, chunked: true},
		{name: "oversized chunked body", body: 65537, chunked: true, reject: true},
	} {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		must(err)
		must(listener.SetDeadline(time.Now().Add(5 * time.Second)))
		mode, expectedPath := "http-valid", "-"
		if tc.renew {
			mode = "http-renew"
		}
		if tc.body > 0 {
			mode = fmt.Sprintf("http-body-%d", tc.body)
		}
		if tc.reject {
			mode = "http-reject"
		}
		if tc.est != "" {
			mode = "http-est-" + tc.est
		}
		if tc.expected != "" {
			expectedPath = filepath.Join(directory, "expected-header")
			must(os.WriteFile(expectedPath, []byte(tc.expected), 0600))
		}
		rootPath := filepath.Join(directory, "outbound-root.pem")
		if tc.untrusted {
			rootPath = filepath.Join(directory, "lite-root.pem")
		}
		endpoint := fmt.Sprintf("https://localhost:%d/v1/enroll", listener.Addr().(*net.TCPAddr).Port)
		command := exec.Command(os.Args[1], filepath.Join(directory, "outbound-key.der"), filepath.Join(directory, "outbound-device.pem"), rootPath, mode, endpoint, expectedPath)
		command.Stdout, command.Stderr = os.Stdout, os.Stderr
		must(command.Start())
		raw, err := listener.Accept()
		must(err)
		listener.Close()
		must(raw.SetDeadline(time.Now().Add(5 * time.Second)))
		config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{broker}}
		if tc.renew {
			config.ClientAuth, config.ClientCAs = tls.RequireAndVerifyClientCert, deviceRoots
		}
		server := tls.Server(raw, config)
		err = server.Handshake()
		if tc.untrusted {
			if err == nil {
				panic("untrusted HTTP issuer was accepted")
			}
		} else {
			must(err)
			request, err := http.ReadRequest(bufio.NewReader(server))
			must(err)
			body, err := io.ReadAll(request.Body)
			must(err)
			request.Body.Close()
			selector := request.Header.Values("X-Wendy-Lite-Anchor")
			if tc.est != "" {
				if request.Method != "GET" || len(body) != 0 || (tc.est == "lite") != (len(selector) == 1 && selector[0] == "issued") ||
					(tc.est == "regular" && len(selector) != 0) {
					panic(fmt.Sprintf("unexpected %s EST request: %s %v", tc.est, request.Method, selector))
				}
			} else if request.Method != "POST" || string(body) != "{}" {
				panic("unexpected enrollment HTTP request")
			} else if len(selector) != 1 || selector[0] != "issued" {
				panic(fmt.Sprintf("enrollment request without the Lite anchor selector: %v", selector))
			}
			if tc.est == "" && !tc.renew && request.Header.Get("Authorization") != "Bearer test-token" {
				panic("missing enrollment token")
			}
			if tc.renew && request.Header.Get("Authorization") != "" {
				panic("renewal sent an enrollment token")
			}
			statusCode := tc.status
			if statusCode == 0 {
				statusCode = 200
			}
			payload, step := "{}", 7
			if tc.body > 0 {
				// Larger records keep the large-body cases fast.
				payload, step = strings.Repeat("A", tc.body), 1000
			}
			framing := fmt.Sprintf("Content-Length: %d\r\n", len(payload))
			if tc.chunked {
				// Without Content-Length the client keeps the body in segments.
				var chunks strings.Builder
				for rest := payload; rest != ""; {
					n := min(3000, len(rest))
					fmt.Fprintf(&chunks, "%x\r\n%s\r\n", n, rest[:n])
					rest = rest[n:]
				}
				chunks.WriteString("0\r\n\r\n")
				framing, payload = "Transfer-Encoding: chunked\r\n", chunks.String()
			}
			response := fmt.Sprintf("HTTP/1.1 %d result\r\n%s%sConnection: close\r\n\r\n%s", statusCode, tc.header, framing, payload)
			if tc.truncate {
				response = strings.TrimSuffix(response, "}")
			}
			// Separate TLS records split both field names and values across parser calls.
			for offset := 0; offset < len(response); {
				end := min(offset+step, len(response))
				if _, err := server.Write([]byte(response[offset:end])); err != nil {
					if !tc.reject {
						must(err)
					}
					break
				}
				offset = end
			}
		}
		server.Close()
		raw.Close()
		if err := command.Wait(); err != nil {
			panic(fmt.Sprintf("HTTP %s: %v", tc.name, err))
		}
		fmt.Println("PASS enrollment HTTP", tc.name)
	}
}
