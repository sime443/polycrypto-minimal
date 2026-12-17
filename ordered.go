package main

import (
	"context"
	"slices"
	"time"
)

// All link selection and waiter changes happen under pool.mu. Front-end
// admission chooses the oldest eligible waiter independently.
// A waiter can leave on assignment, its own deadline, cancellation or
// shutdown. Later callers cannot take an idle connection past a survivor.
func (p *pool) removeWaiterLocked(id uint64) {
	i := slices.Index(p.waitList, id)
	if i < 0 {
		panic("untracked pool waiter")
	}
	p.waitList = slices.Delete(p.waitList, i, i+1)
	if i == 0 && len(p.waitList) > 0 {
		p.signalLocked()
	}
}

func (p *pool) acquire(ctx context.Context) (*slot, error) {
	end := time.Now().Add(queueBudget)
	p.mu.Lock()
	if len(p.waitList) >= 2*maxPerOrigin {
		p.mu.Unlock()
		return nil, errQueueFull
	}
	p.joined++
	id := p.joined
	p.waitList = append(p.waitList, id)
	var timer *time.Timer
	fail := func(err error) (*slot, error) {
		p.removeWaiterLocked(id)
		p.mu.Unlock()
		return nil, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if p.stopped {
			return fail(errUnavailable)
		}
		if !time.Now().Before(end) {
			return fail(errQueueFull)
		}
		if p.waitList[0] == id {
			for off := range len(p.live) {
				i := (p.next + off) % len(p.live)
				for _, s := range p.live[i] {
					if s.busy || !usable(s) {
						continue
					}
					s.busy = true
					p.leases++
					p.next = (i + 1) % len(p.live)
					p.removeWaiterLocked(id)
					p.mu.Unlock()
					return s, nil
				}
			}
		}
		changed := p.changed
		p.mu.Unlock()
		if timer == nil {
			timer = time.NewTimer(time.Until(end))
			defer timer.Stop()
		}
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-changed:
		}
		p.mu.Lock()
	}
}
