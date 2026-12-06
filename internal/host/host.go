package host

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"

	"github.com/edutko/decipher/internal/file"
	"github.com/edutko/decipher/internal/names"
)

func Audit(addr string) (file.Info, error) {
	info := file.Info{
		Description: addr,
	}

	hi, err := interrogateHost(addr)
	if err != nil {
		return info, err
	}

	for _, v := range []uint16{tls.VersionSSL30, tls.VersionTLS10, tls.VersionTLS11} {
		if hi.TLS.TLSVersions[v] {
			info.Attributes = append(info.Attributes, file.Attribute{Name: tls.VersionName(v), Value: "❌ enabled"})
		}
	}
	if hi.TLS.TLSVersions[tls.VersionTLS12] {
		info.Attributes = append(info.Attributes, file.Attribute{Name: tls.VersionName(tls.VersionTLS12), Value: "⚠️ enabled"})
	}
	if hi.TLS.TLSVersions[tls.VersionTLS13] {
		info.Attributes = append(info.Attributes, file.Attribute{Name: tls.VersionName(tls.VersionTLS13), Value: "✅ enabled"})
		anyPQC := false
		for _, g := range pqcGroups {
			if hi.TLS.KexGroups[g] {
				info.Attributes = append(info.Attributes, file.Attribute{Name: groupName(g), Value: "✅ enabled"})
				anyPQC = true
			}
		}
		if !anyPQC {
			info.Attributes = append(info.Attributes, file.Attribute{Name: "PQC KEX groups", Value: "⚠️ none"})
		}
	}

	anyECC256 := false
	for _, cert := range hi.TLS.Certificates {
		if cert.IsCA {
			switch cert.PublicKeyAlgorithm {
			case x509.DSA:
				info.Attributes = append(info.Attributes, file.Attribute{Name: cert.Subject.CommonName, Value: "❌ " + names.DSA})
			case x509.Ed25519:
				info.Attributes = append(info.Attributes, file.Attribute{Name: cert.Subject.CommonName, Value: "❌ " + names.Ed25519})
				anyECC256 = true
			case x509.ECDSA:
				if pk, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
					if pk.Curve == elliptic.P256() {
						info.Attributes = append(info.Attributes, file.Attribute{Name: cert.Subject.CommonName, Value: "❌ " + names.ECDSA + " " + names.Secp256r1})
						anyECC256 = true
					}
				}
			}
		} else {
			switch cert.PublicKeyAlgorithm {
			case x509.DSA:
				info.Attributes = append(info.Attributes, file.Attribute{Name: "Server certificate", Value: "❌ " + names.DSA})
			case x509.Ed25519:
				info.Attributes = append(info.Attributes, file.Attribute{Name: "Server certificate", Value: "⚠️ " + names.Ed25519})
				anyECC256 = true
			case x509.ECDSA:
				if pk, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
					if pk.Curve == elliptic.P256() {
						info.Attributes = append(info.Attributes, file.Attribute{Name: "Server certificate", Value: "⚠️ " + names.ECDSA + " " + names.Secp256r1})
						anyECC256 = true
					}
				}
			}
		}
	}
	if !anyECC256 {
		info.Attributes = append(info.Attributes, file.Attribute{Name: "Certificate chain", Value: "✅ no 256-bit ECC certs"})
	}

	return info, nil
}

func Inspect(addr string) (file.Info, error) {
	info := file.Info{
		Description: addr,
	}

	hi, err := interrogateHost(addr)
	if err != nil {
		return info, err
	}

	info.Attributes = append(info.Attributes, file.Attribute{"IP address", hi.IPAddress.String()})
	info.Attributes = append(info.Attributes, file.Attribute{"Server name", hi.TLS.ServerName})

	var tlsVersions []string
	for v := range hi.TLS.TLSVersions {
		tlsVersions = append(tlsVersions, tls.VersionName(v))
	}
	info.Attributes = append(info.Attributes, file.Attribute{"Protocol versions", strings.Join(tlsVersions, ", ")})
	info.Attributes = append(info.Attributes, file.Attribute{"Cipher suite", tls.CipherSuiteName(hi.TLS.PreferredCipherSuite)})

	var groupNames []string
	for id := range hi.TLS.KexGroups {
		groupNames = append(groupNames, groupName(id))
	}
	info.Attributes = append(info.Attributes, file.Attribute{"Key exchange groups", strings.Join(groupNames, ", ")})

	for _, cert := range hi.TLS.Certificates {
		if certInfo, err := file.GetCertificateInfo(&cert); err == nil {
			info.Children = append(info.Children, certInfo)
		}
	}

	return info, nil
}

func interrogateHost(addr string) (hostInfo, error) {
	var hInfo hostInfo

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		addr = net.JoinHostPort(addr, "443")
		host, _, err = net.SplitHostPort(addr)
		if err != nil {
			return hInfo, err
		}
	}

	ip, cs, err := connect(addr, host, 0, nil, nil)
	if err != nil {
		return hInfo, err
	}

	hInfo.IPAddress = ip
	hInfo.TLS.TLSVersions = getSupportedTLSVersions(addr, host)
	hInfo.TLS.PreferredCipherSuite = cs.CipherSuite

	hInfo.TLS.KexGroups = make(map[tls.CurveID]bool)
	if hInfo.TLS.TLSVersions[tls.VersionTLS12] {
		for _, c := range getSupportedGroups(addr, host, tls.VersionTLS12) {
			hInfo.TLS.KexGroups[c] = true
		}
	}
	if hInfo.TLS.TLSVersions[tls.VersionTLS13] {
		for _, c := range getSupportedGroups(addr, host, tls.VersionTLS13) {
			hInfo.TLS.KexGroups[c] = true
		}
	}

	for _, cert := range cs.PeerCertificates {
		hInfo.TLS.Certificates = append(hInfo.TLS.Certificates, *cert)
	}

	return hInfo, nil
}

func getSupportedTLSVersions(addr, host string) map[uint16]bool {
	supported := make(map[uint16]bool)
	for _, v := range []uint16{tls.VersionSSL30, tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		_, _, err := connect(addr, host, v, nil, nil)
		if err == nil {
			supported[v] = true
		}
	}
	return supported
}

func getSupportedGroups(addr, host string, tlsVersion uint16) []tls.CurveID {
	groups := allTLS12Curves()
	if tlsVersion == tls.VersionTLS13 {
		groups = allTLS13Groups()
	}

	var supported []tls.CurveID
	for _, id := range groups {
		_, _, err := connect(addr, host, tlsVersion, nil, []tls.CurveID{id})
		if err == nil {
			supported = append(supported, id)
		}
	}
	return supported
}

func connect(addr, host string, tlsVersion uint16, cipherSuites []uint16, curves []tls.CurveID) (net.Addr, tls.ConnectionState, error) {
	minTLSVersion := uint16(tls.VersionTLS10)
	maxTLSVersion := uint16(tls.VersionTLS13)
	if tlsVersion != 0 {
		minTLSVersion = tlsVersion
		maxTLSVersion = tlsVersion
	}

	if len(cipherSuites) == 0 {
		cipherSuites = allSuites()
	}

	conn, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		CipherSuites:       cipherSuites,
		MinVersion:         minTLSVersion,
		MaxVersion:         maxTLSVersion,
		CurvePreferences:   curves,
	})
	if err != nil {
		return nil, tls.ConnectionState{}, err
	}
	defer conn.Close()

	return conn.RemoteAddr(), conn.ConnectionState(), nil
}

func allTLS12Curves() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}
}

func allTLS13Groups() []tls.CurveID {
	return append([]tls.CurveID{
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
		ffdhe2048,
		ffdhe3072,
		ffdhe4096,
		ffdhe6144,
		ffdhe8192,
	}, pqcGroups...)
}

var pqcGroups = []tls.CurveID{
	tls.SecP256r1MLKEM768,
	tls.X25519MLKEM768,
	tls.SecP384r1MLKEM1024,
	mlkem512,
	mlkem768,
	tls.MLKEM1024,
}

func allSuites() []uint16 {
	var suites []uint16
	for _, s := range tls.InsecureCipherSuites() {
		suites = append(suites, s.ID)
	}
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	return suites
}

func groupName(id tls.CurveID) string {
	switch id {
	case tls.CurveP256:
		return names.Secp256r1
	case tls.CurveP384:
		return names.Secp384r1
	case tls.CurveP521:
		return names.Secp521r1
	case tls.X25519:
		return names.X25519
	case x448:
		return names.X448
	case ffdhe2048:
		return "ffdhe2048"
	case ffdhe3072:
		return "ffdhe3072"
	case ffdhe4096:
		return "ffdhe4096"
	case ffdhe6144:
		return "ffdhe6144"
	case ffdhe8192:
		return "ffdhe8192"
	case tls.SecP256r1MLKEM768:
		return "SECP256r1MLKEM768"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SECP384r1MLKEM1024"
	case mlkem512:
		return "MLKEM512"
	case mlkem768:
		return "MLKEM768"
	case mlkem1024:
		return "MLKEM1024"
	default:
		return fmt.Sprintf("unknown (%d)", id)
	}
}

const (
	x448 = tls.CurveID(30)

	ffdhe2048 = tls.CurveID(256)
	ffdhe3072 = tls.CurveID(257)
	ffdhe4096 = tls.CurveID(258)
	ffdhe6144 = tls.CurveID(259)
	ffdhe8192 = tls.CurveID(260)

	mlkem512  = tls.CurveID(512)
	mlkem768  = tls.CurveID(513)
	mlkem1024 = tls.CurveID(514)
)

type hostInfo struct {
	IPAddress net.Addr
	TLS       struct {
		ServerName           string
		TLSVersions          map[uint16]bool
		PreferredCipherSuite uint16
		KexGroups            map[tls.CurveID]bool
		Certificates         []x509.Certificate
	}
}
