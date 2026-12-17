package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"
)

// Hybrid key exchange with conventional ECDSA authentication.
// Restrict both the subject public key and issuer signature, even on anchors.
// This adds to normal name, path and purpose checks. It never replaces them.
func allowCertificate(c *x509.Certificate) error {
	if c == nil {
		return errors.New("missing certificate")
	}
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || k == nil || c.PublicKeyAlgorithm != x509.ECDSA {
		return errors.New("certificate key outside ECDSA policy")
	}
	switch k.Curve {
	case elliptic.P256(), elliptic.P384(), elliptic.P521():
	default:
		return errors.New("certificate curve outside policy")
	}
	switch c.SignatureAlgorithm {
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return nil
	}
	return errors.New("certificate issuer signature outside ECDSA policy")
}

func checkChains(sent []*x509.Certificate, chains [][]*x509.Certificate, now time.Time) (from, until time.Time, err error) {
	if len(sent) == 0 || len(chains) == 0 {
		return from, until, errors.New("missing verified certificate path")
	}
	for _, c := range sent {
		if e := allowCertificate(c); e != nil {
			return from, until, e
		}
	}
	for _, chain := range chains {
		if len(chain) < 2 || chain[0] == nil || !chain[0].Equal(sent[0]) || chain[0].IsCA {
			return from, until, errors.New("invalid certificate path")
		}
		for _, c := range chain {
			if e := allowCertificate(c); e != nil {
				return from, until, e
			}
			if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
				return from, until, errors.New("certificate path outside validity window")
			}
			if c.NotBefore.After(from) {
				from = c.NotBefore
			}
			if until.IsZero() || c.NotAfter.Before(until) {
				until = c.NotAfter
			}
		}
	}
	return from, until, nil
}

type verifiedIdentity struct {
	tls.Certificate
	from, until time.Time
}

func (v *verifiedIdentity) usableAt(at time.Time) bool {
	return !at.Before(v.from) && at.Before(v.until)
}

func (id *identity) validateIdentity(cert tls.Certificate, now time.Time) (*verifiedIdentity, error) {
	if id.roots == nil || cert.Leaf == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("missing ingress trust")
	}
	sent := []*x509.Certificate{cert.Leaf}
	intermediates := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return nil, e
		}
		if !c.IsCA {
			return nil, errors.New("unexpected non-CA certificate in ingress chain")
		}
		intermediates.AddCert(c)
		sent = append(sent, c)
	}
	chains, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: id.roots, Intermediates: intermediates, DNSName: id.name, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return nil, err
	}
	from, until, err := checkChains(sent, chains, now)
	if err != nil {
		return nil, err
	}
	return &verifiedIdentity{cert, from, until}, nil
}
