package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

// Both legs have one key exchange policy. No TLS session tickets or fallback.
func hybridTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.Version != tls.VersionTLS13 || s.CurveID != tls.X25519MLKEM768 || s.DidResume {
				return errors.New("hybrid handshake required")
			}
			if len(s.PeerCertificates) != 0 || len(s.VerifiedChains) != 0 {
				_, _, err := checkChains(s.PeerCertificates, s.VerifiedChains, time.Now())
				return err
			}
			return nil // No client certificate on a server-authenticated connection.
		},
	}
}

func fingerprint(c *x509.Certificate) string {
	return fmt.Sprintf("%x", sha256.Sum256(c.Raw))
}

type identity struct {
	name    string
	roots   *x509.CertPool
	current atomic.Pointer[verifiedIdentity]
}

func (id *identity) reload(c config) (bool, error) {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return false, err
	}
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return false, err
		}
	}
	if cert.Leaf.IsCA || !validNow(cert.Leaf) {
		return false, errors.New("invalid ingress certificate or validity period")
	}
	if err := cert.Leaf.VerifyHostname(id.name); err != nil {
		return false, err
	}
	if len(cert.Leaf.ExtKeyUsage) > 0 {
		server := false
		for _, usage := range cert.Leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				server = true
			}
		}
		if !server {
			return false, errors.New("ingress certificate not valid for server authentication")
		}
	}
	next, err := id.validateIdentity(cert, time.Now())
	if err != nil {
		return false, err
	}
	if old := id.current.Load(); old != nil && sameChain(old.Certificate.Certificate, cert.Certificate) {
		return false, nil
	}
	id.current.Store(next)
	return true, nil
}

func sameChain(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func validNow(leaf *x509.Certificate) bool {
	now := time.Now()
	return !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

func (id *identity) serverTLS() *tls.Config {
	cfg := hybridTLS()
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert := id.current.Load()
		if !strings.EqualFold(hello.ServerName, id.name) || cert == nil || !cert.usableAt(time.Now()) {
			return nil, errors.New("invalid server identity")
		}
		return &cert.Certificate, nil
	}
	return cfg
}
