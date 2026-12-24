package main

import (
	"bytes"
	"errors"
	"io"
	"os"
)

const envName = "SSLKEYLOGFILE"

// ScanResult is the static finding for one file.
type ScanResult struct {
	Path           string `json:"path"`
	ContainsSwitch bool   `json:"contains_switch"`
	Error          string `json:"error,omitempty"`
}

func scanFile(path string) ScanResult {
	r := ScanResult{Path: path}
	st, err := os.Stat(path)
	if err == nil && !st.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		r.Error = err.Error()
		return r
	}
	f, err := os.Open(path)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer f.Close()
	r.ContainsSwitch, err = contains(f, []byte(envName))
	if err != nil {
		r.Error = err.Error()
	}
	return r
}

// contains searches a stream in fixed memory. The last len(needle)-1 bytes of
// each chunk are carried over so a match across a chunk boundary is not missed.
func contains(r io.Reader, needle []byte) (bool, error) {
	keep := len(needle) - 1
	buf := make([]byte, 1<<20)
	n := 0
	for {
		m, err := r.Read(buf[n:])
		n += m
		if bytes.Contains(buf[:n], needle) {
			return true, nil
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if n > keep {
			copy(buf, buf[n-keep:n])
			n = keep
		}
	}
}
