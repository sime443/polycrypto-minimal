package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"syscall"
	"testing"
	"time"
)

// Exercise the original two-origin idle-repair assertions without introducing
// a second production path for maintenance.
func (p *pool) replaceIdle(ctx context.Context) {
	for index := range p.live {
		p.repairIdle(ctx, index)
	}
}

func TestRefusedDialOnly(t *testing.T) {
	refusal := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	if !refusedDial(fmt.Errorf("new connection: %w", refusal)) {
		t.Fatal("missed explicit dial refusal")
	}
	for _, err := range []error{nil, errors.New("bad health"), &tls.CertificateVerificationError{},
		context.Canceled, context.DeadlineExceeded, syscall.ECONNREFUSED,
		&net.OpError{Op: "read", Err: syscall.ECONNREFUSED},
		&net.OpError{Op: "dial", Err: syscall.ETIMEDOUT},
		&net.OpError{Op: "dial", Err: syscall.ECONNRESET}} {
		if refusedDial(err) {
			t.Fatalf("unexpected fast retry for %T", err)
		}
	}
}

func TestRecoverySpacing(t *testing.T) {
	base := time.Unix(1000, 0)
	for _, lag := range []time.Duration{0, time.Millisecond, 1200 * time.Millisecond, 13 * time.Second} {
		now, sweep := base, base.Add(refreshInterval)
		count := 0
		for now.Before(base.Add(time.Minute)) {
			count++
			if !now.Before(sweep) {
				sweep = sweep.Add(refreshInterval)
			}
			end := now.Add(lag)
			next := nextRecovery(end, sweep)
			if next.Sub(end) < 2*time.Second || (sweep.Sub(end) >= 2*time.Second && next.After(sweep)) {
				t.Fatalf("round %d lag %v, next %v sweep %v", count, lag, next, sweep)
			}
			now = next
		}
		if count > 30 || (lag == 0 && count != 28) {
			t.Fatalf("%d checks in [0,60s) at lag %v", count, lag)
		}
	}
}

func TestTransportWithdrawalAndFallback(t *testing.T) {
	f := setup(t, "healthy")
	f.write(t)
	p := must(loadService(f.path, slog.New(slog.DiscardHandler))).pool
	t.Cleanup(p.close)
	p.refresh(t.Context())
	f.b.server.Close()
	if !p.reconcile(t.Context(), 1) || p.withdrawn != 2 || p.reserved() != 10 {
		t.Fatal("closed origin failed to enter recovery")
	}
	if !p.reconcile(t.Context(), 1) || p.reserved() != 10 {
		t.Fatal("persistently unavailable origin lost retry status or leaked a permit")
	}
	for _, kind := range []string{"wrong name", "wrong trust", "classical", "failed health"} {
		t.Run(kind, func(t *testing.T) {
			authority, name, curve := f.back, f.cfg.OriginName, tls.X25519MLKEM768
			switch kind {
			case "wrong name":
				name = "other.lab.test"
			case "wrong trust":
				authority = createCA()
			case "classical":
				curve = tls.X25519
			}
			r := newReplica(t, authority, name, "other", curve)
			if kind == "failed health" {
				r.healthy.Store(false)
			}
			p.c.Origins[1] = r.server.Listener.Addr().String()
			if p.reconcile(t.Context(), 1) || p.withdrawn != 2 || p.reserved() != 10 ||
				len(r.visits()) != 0 || p.capacityView().Usable != 10 {
				t.Fatal("failed verification armed a retry, exposed capacity or leaked a permit")
			}
		})
	}
}

func TestDiscardInvalidOrCanceledSet(t *testing.T) {
	for _, outcome := range []string{"expired", "canceled", "short"} {
		t.Run(outcome, func(t *testing.T) {
			p := poolForTest(t)
			p.install(t.Context(), 1, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var fresh []*slot
			for range maxPerOrigin {
				fresh = append(fresh, must(p.open(ctx, 1)))
			}
			switch outcome {
			case "expired":
				fresh[0].expires = time.Now().Add(-time.Second)
			case "canceled":
				cancel()
			case "short":
				fresh[9].dispose()
				fresh = fresh[:9]
			}
			if p.install(ctx, 1, fresh) || p.withdrawn != 2 || p.reserved() != 10 ||
				p.capacityView().Usable != 10 {
				t.Fatal("invalid recovery set committed or leaked")
			}
		})
	}
}
