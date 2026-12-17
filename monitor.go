package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// Read-only observer in a separate process. No control listener, retry,
// admission exemption, forwarding override, or access to the gateway key.
const (
	monitorInterval = 5 * time.Second
	monitorBudget   = 2 * time.Second
	monitorFresh    = 12 * time.Second
)

type watchTarget struct {
	addr, name string
	roots      *x509.CertPool
	ingress    bool
}

type observation struct {
	At        time.Time `json:"at"`
	Up        bool      `json:"up"`
	Status    int       `json:"status"`
	ElapsedMS int64     `json:"elapsed_ms"`
}

type healthCycle struct {
	At        time.Time      `json:"observed_at"`
	Expires   time.Time      `json:"valid_before"`
	Client    observation    `json:"client_path"`
	Origins   [2]observation `json:"private_origins"`
	State     string         `json:"state"`
	Recovered bool           `json:"recovered"`
}

func monitorTargets(path string) (targets [3]watchTarget, err error) {
	c, err := readConfig(path)
	if err != nil {
		return targets, err
	}
	public, err := readRoots(c.IngressCAFile)
	if err != nil {
		return targets, err
	}
	private, err := readRoots(c.OriginCAFile)
	if err != nil {
		return targets, err
	}
	targets[0] = watchTarget{addr: c.Listen, name: c.ServerName, roots: public, ingress: true}
	for i, addr := range c.Origins {
		targets[i+1] = watchTarget{addr: addr, name: c.OriginName, roots: private}
	}
	return targets, nil
}

func (t watchTarget) observe(parent context.Context) (out observation) {
	started := time.Now()
	defer func() { out.At = time.Now().UTC(); out.ElapsedMS = time.Since(started).Milliseconds() }()
	ctx, cancel := context.WithTimeout(parent, monitorBudget)
	defer cancel()
	cfg := hybridTLS()
	cfg.ServerName = t.name
	cfg.RootCAs = t.roots
	cfg.NextProtos = []string{"http/1.1"}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	if t.ingress {
		cfg.NextProtos = ingressALPN()
		protocols.SetHTTP2(true)
	}
	var dialer net.Dialer
	tr := &http.Transport{TLSClientConfig: cfg, Protocols: protocols, DisableCompression: true,
		MaxResponseHeaderBytes: 32 << 10, MaxConnsPerHost: 1,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", t.addr)
		}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+t.name+"/health", nil)
	if err != nil {
		return
	}
	req.Header.Set("Cache-Control", "no-store")
	res, err := tr.RoundTrip(req)
	if err != nil {
		return
	}
	defer res.Body.Close()
	out.Status = res.StatusCode
	if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.StatusCode != 200 {
		return
	}
	h1 := res.Proto == "HTTP/1.1" && res.TLS.NegotiatedProtocol == "http/1.1"
	h2 := t.ingress && res.ProtoMajor == 2 && res.TLS.NegotiatedProtocol == "h2"
	if !h1 && !h2 {
		return
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 4))
	out.Up = err == nil && ctx.Err() == nil && string(data) == "ok\n"
	return
}

func (c healthCycle) classify(now time.Time) string {
	for _, o := range []observation{c.Client, c.Origins[0], c.Origins[1]} {
		if o.At.IsZero() || now.Before(o.At) || now.Sub(o.At) >= monitorFresh {
			return "unknown"
		}
	}
	if c.Client.Up && c.Origins[0].Up && c.Origins[1].Up {
		return "healthy"
	}
	if c.Client.Up {
		return "private_degraded"
	}
	if c.Origins[0].Up || c.Origins[1].Up {
		return "client_path_down"
	}
	return "both_down"
}

func sampleHealth(ctx context.Context, targets [3]watchTarget, prev *healthCycle) healthCycle {
	type result struct {
		i int
		o observation
	}
	var data [3]observation
	done := make(chan result, 3)
	for i, t := range targets {
		go func() { done <- result{i, t.observe(ctx)} }()
	}
	for range targets {
		r := <-done
		data[r.i] = r.o
	}
	c := healthCycle{At: time.Now().UTC(), Client: data[0], Origins: [2]observation{data[1], data[2]}}
	c.Expires = c.Client.At.Add(monitorFresh)
	for _, o := range c.Origins {
		if end := o.At.Add(monitorFresh); end.Before(c.Expires) {
			c.Expires = end
		}
	}
	c.State = c.classify(c.At)
	if prev != nil && c.State == "healthy" {
		before := prev.classify(c.At)
		c.Recovered = before != "unknown" && before != "healthy"
	}
	return c
}

func runMonitor(ctx context.Context, path string, once bool, writer io.Writer) error {
	targets, err := monitorTargets(path)
	if err != nil {
		return err
	}
	tick := time.NewTicker(monitorInterval)
	defer tick.Stop()
	enc := json.NewEncoder(writer)
	var prev *healthCycle
	for {
		c := sampleHealth(ctx, targets, prev)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := enc.Encode(c); err != nil {
			return err
		}
		if once {
			if c.State != "healthy" {
				return errors.New("health check not green")
			}
			return nil
		}
		prev = &c
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
