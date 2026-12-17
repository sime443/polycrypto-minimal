package main

import (
	"io"
	"net/http"
	"os"
	"time"
)

// The handler sets the overall deadline before proxying. Bound each downstream
// operation, then leave the full remaining budget for the next upstream read.
const writeIdle = 5 * time.Second

type progressWriter struct {
	http.ResponseWriter
	end time.Time
}

func (w *progressWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *progressWriter) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	return w.send(b, false)
}

func (w *progressWriter) FlushError() error {
	_, err := w.send(nil, true)
	return err
}

func (w *progressWriter) send(b []byte, flush bool) (int, error) {
	now := time.Now()
	if !now.Before(w.end) {
		return 0, os.ErrDeadlineExceeded
	}
	rc := http.NewResponseController(w.ResponseWriter)
	until := now.Add(writeIdle)
	if until.After(w.end) {
		until = w.end
	}
	if err := rc.SetWriteDeadline(until); err != nil {
		return 0, err
	}
	var n int
	var err error
	if flush {
		err = rc.Flush()
	} else {
		n, err = w.ResponseWriter.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
	}
	if err != nil {
		return n, err
	}
	if !time.Now().Before(until) {
		return n, os.ErrDeadlineExceeded
	}
	if until.Before(w.end) {
		err = rc.SetWriteDeadline(w.end)
	}
	return n, err
}
