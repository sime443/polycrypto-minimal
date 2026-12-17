package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type config struct {
	Listen            string   `json:"listen"`
	ServerName        string   `json:"server_name"`
	CertFile          string   `json:"cert_file"`
	IngressCAFile     string   `json:"ingress_ca_file"`
	KeyFile           string   `json:"key_file"`
	ClientCAFile      string   `json:"client_ca_file,omitempty"`
	OriginName        string   `json:"origin_name"`
	OriginCAFile      string   `json:"origin_ca_file"`
	Origins           []string `json:"origins"`
	RequestsPerSecond int      `json:"requests_per_second"`
	Burst             int      `json:"burst"`
	MaxConnections    int      `json:"max_connections"`
	MaxInFlight       int      `json:"max_in_flight"`
	MaxBodyBytes      int64    `json:"max_body_bytes"`
}

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func dnsName(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func (c config) validate() error {
	if !dnsName(c.ServerName) || !dnsName(c.OriginName) || c.ServerName == c.OriginName {
		return errors.New("use distinct lowercase DNS names for gateway and origin")
	}
	if c.CertFile == "" || c.KeyFile == "" || c.OriginCAFile == "" || c.IngressCAFile == "" {
		return errors.New("provide ingress certificate, private key and separate ingress and origin CA paths")
	}
	if len(c.Origins) != 2 {
		return errors.New("two origin addresses required")
	}
	seen := map[netip.AddrPort]bool{}
	for _, addr := range []string{c.Listen, c.Origins[0], c.Origins[1]} {
		ap, err := netip.ParseAddrPort(addr)
		ip := ap.Addr()
		if err != nil || ap.Port() == 0 || ap.String() != addr || ip.Zone() != "" || ip.Is4In6() || !(ip.IsPrivate() || ip.IsLoopback()) || seen[ap] {
			return errors.New("listen and origins must be distinct canonical private or loopback IP:port pairs")
		}
		seen[ap] = true
	}
	if c.MaxConnections < 1 || c.MaxConnections > 1024 || c.MaxInFlight < 1 || c.MaxInFlight > 2*maxPerOrigin ||
		c.RequestsPerSecond < 1 || c.RequestsPerSecond > 10000 || c.Burst < 1 || c.Burst > 1000 ||
		c.MaxBodyBytes < 1 || c.MaxBodyBytes > 8<<20 || int64(c.MaxInFlight)*c.MaxBodyBytes > 64<<20 {
		return errors.New("invalid or absent limits, see gateway.example.json and README")
	}
	return nil
}

func readConfig(path string) (config, error) {
	var c config
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("read configuration: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return c, errors.New("trailing configuration data")
	}
	if err := c.validate(); err != nil {
		return c, err
	}
	for _, p := range []*string{&c.CertFile, &c.KeyFile, &c.IngressCAFile, &c.OriginCAFile, &c.ClientCAFile} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(filepath.Dir(path), *p)
		}
	}
	return c, nil
}

// Origin trust is exclusive. Never fall back to the machine's root store.
func readRoots(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, errors.New("empty CA bundle")
	}
	for len(b) > 0 {
		block, rest := pem.Decode(b)
		if block == nil || !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) ||
			block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("expected only CA certificates")
		}
		crt, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !crt.IsCA || !crt.BasicConstraintsValid {
			return nil, errors.New("expected a CA")
		}
		if err := allowCertificate(crt); err != nil {
			return nil, err
		}
		pool.AddCert(crt)
		b = bytes.TrimSpace(rest)
	}
	return pool, nil
}
