//go:build ignore

// Generate disposable certificates for the Lite authority and operator policy.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const organization = "2558fd76-afc7-466e-9613-6b715296a526"
const tenant = "spiffe://wendy.sh/tenant/" + organization + "/"
const operatorURI = tenant + "operator/test-user"

var liteEKU = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65441, 1, 9}
var clientEKU = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
var keyUsageOID = asn1.ObjectIdentifier{2, 5, 29, 15}
var extendedKeyUsageOID = asn1.ObjectIdentifier{2, 5, 29, 37}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func newKey(curve elliptic.Curve) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	must(err)
	return key
}

func uris(values ...string) []*url.URL {
	var result []*url.URL
	for _, value := range values {
		parsed, err := url.Parse(value)
		must(err)
		result = append(result, parsed)
	}
	return result
}

func certificate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Lite test authority"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
		MaxPathLen: 0, MaxPathLenZero: true,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
}

func operator() *x509.Certificate {
	leaf := certificate()
	leaf.SerialNumber = big.NewInt(2)
	leaf.Subject.CommonName = "Lite test operator"
	leaf.IsCA = false
	leaf.MaxPathLenZero = false
	leaf.KeyUsage = x509.KeyUsageDigitalSignature
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	leaf.UnknownExtKeyUsage = []asn1.ObjectIdentifier{liteEKU}
	leaf.URIs = uris(operatorURI)
	return leaf
}

func issue(template, parent *x509.Certificate, key, signer crypto.Signer) []byte {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	must(err)
	return der
}

func extension(template *x509.Certificate, oid asn1.ObjectIdentifier, critical bool, value any) {
	der, err := asn1.Marshal(value)
	must(err)
	template.ExtraExtensions = append(template.ExtraExtensions,
		pkix.Extension{Id: oid, Critical: critical, Value: der})
}

func main() {
	if len(os.Args) != 2 {
		panic("usage: lite_authority_test_driver.go lite_authority_test")
	}
	directory, err := os.MkdirTemp("", "wendy-lite-authority-")
	must(err)
	defer os.RemoveAll(directory)
	write := func(name string, data []byte) string {
		path := filepath.Join(directory, name)
		must(os.WriteFile(path, data, 0600))
		return path
	}
	run := func(args ...string) {
		command := exec.Command(os.Args[1], args...)
		if output, err := command.CombinedOutput(); err != nil {
			panic(fmt.Sprintf("%v: %v\n%s", args, err, output))
		}
	}
	authority := func(name, header string, der []byte, valid bool) {
		expected := "invalid"
		if valid {
			expected = "valid"
		}
		run("authority", write(name+".header", []byte(header)), expected, write(name+".der", der))
		fmt.Println("PASS Lite authority", name)
	}
	// A stored pin has the same profile as the header's certificate.
	pin := func(name string, der []byte, valid bool) {
		authority(name, base64.StdEncoding.EncodeToString(der), der, valid)
		expected := "invalid"
		if valid {
			expected = "valid"
		}
		run("pin", write(name+".pin", der), expected)
		fmt.Println("PASS Lite stored pin", name)
	}
	rootKey := newKey(elliptic.P256())
	otherKey := newKey(elliptic.P256())
	root := certificate()
	rootDER := issue(root, root, rootKey, rootKey)
	encoded := base64.StdEncoding.EncodeToString
	// Firmware refuses the self-signed form, even when valid.
	pin("self-signed", rootDER, false)
	// The issued form (X-Wendy-Lite-Anchor: issued), signed by the tenant's
	// Lite parent, which the board never receives.
	parentKey := newKey(elliptic.P256())
	liteParent := certificate()
	liteParent.Subject.CommonName = "Lite test parent"
	liteParent.SubjectKeyId = []byte{1, 2, 3, 4}
	rsaParentKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	issuedDER := issue(root, liteParent, rootKey, parentKey)
	pin("issued-pathlen-zero", issuedDER, true)
	// Signed by its own key, with an issuer name that differs from its subject
	// only in case: mbedTLS matches such names, so it is self-signed.
	caseIssuer := certificate()
	caseIssuer.Subject.CommonName = strings.ToLower(root.Subject.CommonName)
	pin("self-signed-issuer-case", issue(root, caseIssuer, rootKey, rootKey), false)
	{
		for _, name := range []string{
			"not-ca", "missing-basic-constraints", "missing-key-usage", "wrong-key-usage", "extra-key-usage",
			"omitted-path-length", "unlimited-path-length", "positive-path-length", "negative-path-length",
			"p384-key", "rsa-key", "ed25519-key", "sha384-signature",
			"rsa-parent", "expired", "future", "tampered", "truncated", "extra-der", "two-authorities",
		} {
			template := certificate()
			var key, signer crypto.Signer = rootKey, parentKey
			parent := liteParent
			valid := false
			switch name {
			case "not-ca":
				template.IsCA = false
				template.MaxPathLenZero = false
			case "missing-basic-constraints":
				template.BasicConstraintsValid = false
			case "omitted-path-length":
				template.MaxPathLenZero = false
			case "unlimited-path-length":
				template.MaxPathLen, template.MaxPathLenZero = -1, false
			case "positive-path-length":
				template.MaxPathLen, template.MaxPathLenZero = 1, false
			case "negative-path-length":
				extension(template, asn1.ObjectIdentifier{2, 5, 29, 19}, true, struct {
					IsCA       bool
					MaxPathLen int
				}{true, -1})
			case "missing-key-usage":
				template.KeyUsage = 0
			case "wrong-key-usage":
				template.KeyUsage = x509.KeyUsageDigitalSignature
			case "extra-key-usage":
				template.KeyUsage |= x509.KeyUsageCRLSign
				valid = true
			case "p384-key":
				key = newKey(elliptic.P384())
			case "rsa-key":
				key, err = rsa.GenerateKey(rand.Reader, 2048)
				must(err)
			case "ed25519-key":
				_, key, err = ed25519.GenerateKey(rand.Reader)
				must(err)
			case "sha384-signature":
				template.SignatureAlgorithm = x509.ECDSAWithSHA384
			case "rsa-parent":
				signer, template.SignatureAlgorithm = rsaParentKey, x509.SHA256WithRSA
			case "expired":
				template.NotAfter = time.Now().Add(-time.Minute)
				valid = true // The boot clock is not authenticated during enrollment.
			case "future":
				template.NotBefore = time.Now().Add(time.Minute)
				valid = true
			}
			der := issue(template, parent, key, signer)
			switch name {
			case "tampered":
				der[len(der)-1] ^= 1
				// The signature cannot be checked without the Lite parent.
				valid = true
			case "truncated":
				der = der[:len(der)-1]
			case "extra-der":
				der = append(der, 0)
			case "two-authorities":
				der = append(der, rootDER...)
			}
			pin("issued-"+name, der, valid)
		}
	}

	// Control DER size despite the one-byte variation in ECDSA signatures.
	sizedAuthority := func(size int) []byte {
		padding := size - len(rootDER) - 20
		for attempt := 0; attempt < 100; attempt++ {
			template := certificate()
			extension(template, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65441, 99, 1}, false, make([]byte, padding))
			der := issue(template, liteParent, rootKey, parentKey)
			if len(der) == size {
				return der
			}
			padding += size - len(der)
		}
		panic("could not generate authority certificate at exact size")
	}
	limit := sizedAuthority(3072)
	authority("header-at-limit", encoded(limit), limit, true)
	oversize := sizedAuthority(3073)
	authority("header-over-limit", encoded(oversize), oversize, false)
	padded := sizedAuthority(601)
	header := encoded(padded)
	urlEncoded := base64.URLEncoding.EncodeToString(padded)
	if urlEncoded == header {
		// Keep the alphabet rejection case deterministic for random test keys.
		urlEncoded = "-" + header[1:]
	}
	for _, test := range []struct{ name, value string }{
		{"empty", ""}, {"whitespace", " " + header}, {"newline", header[:20] + "\n" + header[20:]},
		{"trailing-whitespace", header + " "}, {"missing-padding", strings.TrimRight(header, "=")},
		{"extra-padding", header + "="}, {"invalid-character", "!" + header[1:]},
		{"base64url", urlEncoded},
		{"pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: padded}))},
		{"non-der", encoded([]byte("not a certificate"))},
		{"invalid-length", "A"}, {"bound-junk", strings.Repeat("A", 4096)},
		{"over-bound-junk", strings.Repeat("A", 4097)},
	} {
		authority(test.name, test.value, padded, false)
	}
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for _, size := range []int{601, 602} {
		der := sizedAuthority(size)
		canonical := encoded(der)
		last := strings.IndexByte(canonical, '=') - 1
		index := strings.IndexByte(alphabet, canonical[last])
		noncanonical := canonical[:last] + string(alphabet[index+1]) + canonical[last+1:]
		authority(fmt.Sprintf("noncanonical-padding-%d", size%3), noncanonical, der, false)
	}

	// The Lite Device CA pin: the board's own identity and peer device chains
	// verify against the issued form only. A self-signed copy on the wire is
	// never an anchor; in the device roots it fails the whole bundle.
	liteDeviceCA := func(key, signer crypto.Signer, parent *x509.Certificate, change func(*x509.Certificate)) []byte {
		template := certificate()
		template.Subject = pkix.Name{CommonName: organization + " Lite Device CA"}
		template.SubjectKeyId = []byte{9, 9, 9, 9}
		template.KeyUsage |= x509.KeyUsageCRLSign
		if change != nil {
			change(template)
		}
		if parent == nil {
			parent = template
		}
		return issue(template, parent, key, signer)
	}
	deviceCAKey := newKey(elliptic.P256())
	twinDER := liteDeviceCA(deviceCAKey, deviceCAKey, nil, nil)
	issuedCADER := liteDeviceCA(deviceCAKey, parentKey, liteParent, nil)
	// Self-signed, with an issuer name that differs from its subject only in case.
	caseParent := certificate()
	caseParent.Subject = pkix.Name{CommonName: strings.ToLower(organization + " Lite Device CA")}
	caseIssuerDER := liteDeviceCA(deviceCAKey, deviceCAKey, caseParent, nil)
	selfSignedOperatorCA := liteDeviceCA(otherKey, otherKey, nil, func(t *x509.Certificate) {
		t.Subject = pkix.Name{CommonName: organization + " Lite Operator CA"}
	})
	otherKey2 := newKey(elliptic.P256())
	otherCADER := liteDeviceCA(otherKey2, parentKey, liteParent, nil)
	const deviceID = "00000000-0000-4000-8000-000000000004"
	deviceLeafKey := newKey(elliptic.P256())
	deviceLeaf := operator()
	deviceLeaf.Subject.CommonName = deviceID
	deviceLeaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	deviceLeaf.UnknownExtKeyUsage = nil
	deviceLeaf.URIs = uris(tenant + "device/" + deviceID)
	twinTemplate, err := x509.ParseCertificate(twinDER)
	must(err)
	deviceLeafDER := issue(deviceLeaf, twinTemplate, deviceLeafKey, deviceCAKey)
	deviceKeyDER, err := x509.MarshalPKCS8PrivateKey(deviceLeafKey)
	must(err)
	keyPath := write("device-key.der", deviceKeyDER)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for _, test := range []struct {
		name         string
		chain, roots []byte
		valid        bool
	}{
		{"issued-chain-issued-pin", join(deviceLeafDER, issuedCADER), issuedCADER, true},
		{"self-signed-chain-issued-pin", join(deviceLeafDER, twinDER), issuedCADER, true},
		{"self-signed-chain-self-signed-pin", join(deviceLeafDER, twinDER), twinDER, false},
		{"issued-chain-self-signed-pin", join(deviceLeafDER, issuedCADER), twinDER, false},
		{"issued-chain-self-signed-issuer-case-pin", join(deviceLeafDER, issuedCADER), caseIssuerDER, false},
		{"issued-chain-issued-and-self-signed-pins", join(deviceLeafDER, issuedCADER), join(issuedCADER, twinDER), false},
		{"issued-chain-self-signed-operator-ca-root", join(deviceLeafDER, issuedCADER), join(issuedCADER, selfSignedOperatorCA), false},
		{"leaf-issued-pin", deviceLeafDER, issuedCADER, true},
		{"issued-chain-other-key-pin", join(deviceLeafDER, issuedCADER), otherCADER, false},
		{"issued-chain-unrelated-pin", join(deviceLeafDER, issuedCADER), rootDER, false},
	} {
		expected := "invalid"
		if test.valid {
			expected = "valid"
		}
		run("device", write(test.name+".chain", test.chain), expected, write(test.name+".roots", test.roots),
			keyPath, organization, deviceID)
		fmt.Println("PASS Lite Device CA", test.name)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	must(err)
	mldsaParent := certificate()
	mldsaParent.Subject.CommonName = organization + " Intermediate CA"
	mldsaParent.SignatureAlgorithm = 0
	// ML-DSA device roots beside the Lite pin, as an ML-DSA-capable board holds
	// them: a self-signed Lite CA there fails the whole bundle on every build.
	mldsaRoot := certificate()
	mldsaRoot.Subject.CommonName = "Lite test ML-DSA root"
	mldsaRoot.SignatureAlgorithm = 0
	mldsaRoot.MaxPathLen, mldsaRoot.MaxPathLenZero = -1, false
	mldsaRootDER := issue(mldsaRoot, mldsaRoot, mldsaKey, mldsaKey)
	for _, test := range []struct {
		name  string
		roots []byte
		valid bool
	}{
		{"mldsa-root-issued-pin", join(mldsaRootDER, issuedCADER), true},
		{"mldsa-root-issued-and-self-signed-pins", join(mldsaRootDER, issuedCADER, twinDER), false},
		{"mldsa-root-self-signed-operator-ca", join(mldsaRootDER, issuedCADER, selfSignedOperatorCA), false},
	} {
		expected := "invalid"
		if test.valid {
			expected = "valid"
		}
		run("device", write(test.name+".chain", join(deviceLeafDER, issuedCADER)), expected,
			write(test.name+".roots", test.roots), keyPath, organization, deviceID)
		fmt.Println("PASS Lite Device CA", test.name)
	}
	for _, test := range []struct {
		name, form string
		der        []byte
		valid      bool
	}{
		{"self-signed", "other", twinDER, false},
		{"issued", "issued", issuedCADER, true},
		{"issued-other-tenant", "issued", liteDeviceCA(deviceCAKey, parentKey, liteParent, func(t *x509.Certificate) {
			t.Subject.CommonName = "3558fd76-afc7-466e-9613-6b715296a526 Lite Device CA"
		}), false},
		{"mldsa-signed", "other", liteDeviceCA(deviceCAKey, mldsaKey, mldsaParent, func(t *x509.Certificate) {
			t.SignatureAlgorithm = 0
		}), false},
		{"issued-sha384", "other", liteDeviceCA(deviceCAKey, parentKey, liteParent, func(t *x509.Certificate) {
			t.SignatureAlgorithm = x509.ECDSAWithSHA384
		}), false},
		{"issued-path-length-one", "other", liteDeviceCA(deviceCAKey, parentKey, liteParent, func(t *x509.Certificate) {
			t.MaxPathLen, t.MaxPathLenZero = 1, false
		}), false},
		{"issued-not-ca", "other", liteDeviceCA(deviceCAKey, parentKey, liteParent, func(t *x509.Certificate) {
			t.IsCA, t.MaxPathLenZero, t.KeyUsage = false, false, x509.KeyUsageDigitalSignature
		}), false},
		{"issued-p384", "other", liteDeviceCA(newKey(elliptic.P384()), parentKey, liteParent, nil), false},
	} {
		expected := "invalid"
		if test.valid {
			expected = "valid"
		}
		run("anchor", write("anchor-"+test.name+".der", test.der), expected, organization, test.form)
		fmt.Println("PASS Lite Device CA anchor", test.name)
	}

	leafKey := newKey(elliptic.P256())
	validDER := issue(operator(), root, leafKey, rootKey)
	run("arguments", write("arguments.der", validDER), "valid", organization)
	for _, name := range []string{
		"valid", "reversed-eku", "critical-eku", "missing-basic-constraints", "nested-operator",
		"wrong-tenant", "invalid-tenant", "device-role", "missing-uri", "duplicate-uri", "extra-uri", "invalid-uri",
		"missing-key-usage", "noncritical-key-usage", "wrong-key-usage", "extra-key-usage", "unknown-key-usage", "duplicate-key-usage",
		"missing-eku", "missing-client-eku", "missing-lite-eku", "extra-eku", "extra-unknown-eku",
		"duplicate-client-eku", "duplicate-lite-eku", "duplicate-eku-extension", "wrong-lite-eku", "ca-leaf", "p384-leaf", "rsa-leaf", "ed25519-leaf",
		"truncated", "extra-der", "two-leaves", "pem-leaf",
	} {
		leaf := operator()
		var key crypto.Signer = leafKey
		targetTenant := organization
		valid := false
		switch name {
		case "valid":
			valid = true
		case "reversed-eku", "critical-eku":
			extension(leaf, extendedKeyUsageOID, name == "critical-eku", []asn1.ObjectIdentifier{liteEKU, clientEKU})
			valid = true
		case "missing-basic-constraints":
			leaf.BasicConstraintsValid = false
			valid = true
		case "nested-operator":
			leaf.URIs = uris(tenant + "operator/Auth0_user-1.test/nested")
			valid = true
		case "wrong-tenant":
			targetTenant = "3558fd76-afc7-466e-9613-6b715296a526"
		case "invalid-tenant":
			targetTenant = "not-a-tenant"
		case "device-role":
			leaf.URIs = uris(tenant + "device/test-device")
		case "missing-uri":
			leaf.URIs = nil
		case "duplicate-uri":
			leaf.URIs = uris(operatorURI, operatorURI)
		case "extra-uri":
			leaf.URIs = uris(operatorURI, "https://wendy.sh/operator")
		case "invalid-uri":
			leaf.URIs = uris(operatorURI + "?role=operator")
		case "missing-key-usage":
			leaf.KeyUsage = 0
		case "noncritical-key-usage":
			extension(leaf, keyUsageOID, false, asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
		case "wrong-key-usage":
			leaf.KeyUsage = x509.KeyUsageKeyEncipherment
		case "extra-key-usage":
			leaf.KeyUsage |= x509.KeyUsageKeyAgreement
		case "unknown-key-usage":
			extension(leaf, keyUsageOID, true, asn1.BitString{Bytes: []byte{0x80, 0x40}, BitLength: 10})
		case "duplicate-key-usage":
			for i := 0; i < 2; i++ {
				extension(leaf, keyUsageOID, true, asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
			}
		case "missing-eku":
			leaf.ExtKeyUsage, leaf.UnknownExtKeyUsage = nil, nil
		case "missing-client-eku":
			leaf.ExtKeyUsage = nil
		case "missing-lite-eku":
			leaf.UnknownExtKeyUsage = nil
		case "extra-eku":
			leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		case "extra-unknown-eku":
			leaf.UnknownExtKeyUsage = append(leaf.UnknownExtKeyUsage, asn1.ObjectIdentifier{1, 2, 3, 4})
		case "duplicate-client-eku":
			leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		case "duplicate-lite-eku":
			leaf.UnknownExtKeyUsage = append(leaf.UnknownExtKeyUsage, liteEKU)
		case "duplicate-eku-extension":
			for i := 0; i < 2; i++ {
				extension(leaf, extendedKeyUsageOID, false, []asn1.ObjectIdentifier{clientEKU, liteEKU})
			}
		case "wrong-lite-eku":
			leaf.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 65441, 1, 8}}
		case "ca-leaf":
			leaf.IsCA = true
		case "p384-leaf":
			key = newKey(elliptic.P384())
		case "rsa-leaf":
			key, err = rsa.GenerateKey(rand.Reader, 2048)
			must(err)
		case "ed25519-leaf":
			_, key, err = ed25519.GenerateKey(rand.Reader)
			must(err)
		}
		der := issue(leaf, root, key, rootKey)
		switch name {
		case "truncated":
			der = der[:len(der)-1]
		case "extra-der":
			der = append(der, 0)
		case "two-leaves":
			der = append(der, validDER...)
		case "pem-leaf":
			der = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
		expected := "invalid"
		if valid {
			expected = "valid"
		}
		run("operator", write("operator-"+name+".der", der), expected, targetTenant)
		fmt.Println("PASS Lite operator", name)
	}
}
