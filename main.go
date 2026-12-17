// Polycrypto Gateway is an experimental, hybrid-only HTTPS reverse proxy.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

const version = "v0.1.0-alpha.1"

// Offer HTTP/2 first on the public path. Origin leases remain HTTP/1.1.
func ingressALPN() []string { return []string{"h2", "http/1.1"} }

type service struct {
	cfg    config
	id     *identity
	pool   *pool
	server *http.Server
	log    *slog.Logger
}

func loadService(path string, logger *slog.Logger) (*service, error) {
	c, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	ingressCAs, err := readRoots(c.IngressCAFile)
	if err != nil {
		return nil, fmt.Errorf("ingress trust: %w", err)
	}
	id := &identity{name: c.ServerName, roots: ingressCAs}
	if _, err := id.reload(c); err != nil {
		return nil, fmt.Errorf("ingress certificate: %w", err)
	}
	roots, err := readRoots(c.OriginCAFile)
	if err != nil {
		return nil, fmt.Errorf("origin trust: %w", err)
	}
	p := newPool(c, roots, logger)
	front := id.serverTLS()
	front.NextProtos = ingressALPN()
	verify := front.VerifyConnection
	front.VerifyConnection = func(cs tls.ConnectionState) error {
		err := verify(cs)
		p.front.checked(err)
		return err
	}
	if c.ClientCAFile != "" {
		cas, err := readRoots(c.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("client trust: %w", err)
		}
		front.ClientCAs = cas
		front.ClientAuth = tls.VerifyClientCertIfGiven
	}
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	srv := &http.Server{
		Handler: newGateway(p), TLSConfig: front, Protocols: protocols,
		ConnContext:       withFront,
		ConnState:         p.front.connectionState,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 32},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 45 * time.Second, MaxHeaderBytes: 32 << 10,
		DisableGeneralOptionsHandler: true, ErrorLog: quietLog,
	}
	return &service{cfg: c, id: id, pool: p, server: srv, log: logger}, nil
}

func (s *service) maintain(ctx context.Context) {
	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()
	// Each origin owns its timers and all of its maintenance work. Neither
	// a slow probe nor a blocked rotation can stall the other origin or reload.
	var workers sync.WaitGroup
	for index := range s.pool.live {
		workers.Go(func() { s.pool.maintainOrigin(ctx, index) })
	}
	defer workers.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, err := s.id.reload(s.cfg)
			if err != nil {
				s.log.Warn("ingress certificate reload rejected")
			} else if changed {
				s.log.Info("ingress certificate replaced", "cert_sha256", fingerprint(s.id.current.Load().Leaf))
			}
		}
	}
}

func (s *service) serve(ctx context.Context, ln net.Listener) error {
	defer s.pool.observeResources()
	s.pool.refresh(ctx)
	if ctx.Err() != nil {
		ln.Close()
		s.pool.close()
		return nil
	}
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.maintain(run) }()
	stopBackends := sync.OnceFunc(func() {
		cancel()
		<-done
		s.pool.close()
	})
	defer stopBackends()
	result := make(chan error, 1)
	go func() {
		ll := limitConnections(ln, s.cfg.MaxConnections)
		ll.front = &s.pool.front
		secure := newGuardedListener(ll, s.server.TLSConfig, &s.pool.front.guard)
		result <- s.server.Serve(secure)
	}()
	s.log.Info("listening", "version", version, "address", ln.Addr().String(), "ready", s.pool.ready(),
		"cert_sha256", fingerprint(s.id.current.Load().Leaf))
	select {
	case err := <-result:
		s.server.Close()
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	case <-ctx.Done():
		if s.pool.front.freezeH2() {
			s.server.RegisterOnShutdown(s.pool.front.scheduleH2Drain)
		}
		s.log.Info("draining")
		drain, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if err := s.server.Shutdown(drain); err != nil {
			s.server.Close()
			return err
		}
		if err := <-result; err != http.ErrServerClosed {
			return err
		}
		// Finish independent cleanup while any final client close runs.
		stopBackends()
		if err := s.pool.front.waitClosed(drain); err != nil {
			return fmt.Errorf("waiting for front connections to close: %w", err)
		}
		s.log.Info("stopped")
		return nil
	}
}

func run() error {
	path := flag.String("config", "gateway.json", "path to gateway configuration")
	check := flag.Bool("check", false, "check configuration and local certificate files without networking")
	showVersion := flag.Bool("version", false, "print version and exit")
	monitor := flag.Bool("monitor", false, "observe the client and private paths independently without starting a gateway")
	once := flag.Bool("once", false, "run one monitor cycle and exit")
	flag.Parse()
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if *showVersion {
		fmt.Println("polycrypto-gateway", version)
		return nil
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if *once && !*monitor || *monitor && *check {
		return fmt.Errorf("use -once with -monitor and run -check separately")
	}
	if *monitor {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return runMonitor(ctx, *path, *once, os.Stdout)
	}
	svc, err := loadService(*path, logger)
	if err != nil {
		return err
	}
	if *check {
		fmt.Println("configuration and local certificate files OK")
		return nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	listener, err := net.Listen("tcp", svc.cfg.Listen)
	if err != nil {
		return err
	}
	return svc.serve(ctx, listener)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}
