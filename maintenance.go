package main

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"
)

const recoveryFloor = 2 * time.Second

// Restrict acceleration to an explicit TCP connect refusal. Read errors,
// timeouts, certificate failures and application responses cannot arm it.
func refusedDial(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial" && errors.Is(op.Err, syscall.ECONNREFUSED)
}

// Fit checks evenly before the regular sweep. Include the sweep in the
// spacing limit. A late wake consumes one round and never queues old ones.
func nextRecovery(now, sweep time.Time) time.Time {
	left := sweep.Sub(now)
	if left < recoveryFloor {
		return now.Add(recoveryFloor)
	}
	intervals := left / recoveryFloor
	return now.Add(left / intervals)
}

func (p *pool) maintainOrigin(ctx context.Context, index int) {
	// Check twice per second. repairIdle still limits attempts to one per second.
	upkeep := time.NewTicker(500 * time.Millisecond)
	defer upkeep.Stop()
	sweep := time.Now().Add(refreshInterval)
	check := time.NewTimer(time.Until(sweep))
	defer check.Stop()
	retrying := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-upkeep.C:
			p.repairIdle(ctx, index)
		case <-check.C:
			if ctx.Err() != nil {
				return
			}
			p.mu.Lock()
			wasLive := len(p.live[index]) > 0
			p.mu.Unlock()
			wasRetry := retrying
			refused := p.reconcile(ctx, index)
			retrying = refused && (wasLive || wasRetry)
			now := time.Now()
			if !now.Before(sweep) {
				sweep = sweep.Add(refreshInterval)
				if !now.Before(sweep) {
					sweep = now.Add(refreshInterval)
				}
			}
			next := sweep
			if retrying {
				next = nextRecovery(now, sweep)
			} else if wasRetry && next.Sub(now) < recoveryFloor {
				// A delayed round can finish just before the regular sweep.
				next = now.Add(recoveryFloor)
			}
			check.Reset(time.Until(next))
		}
	}
}
