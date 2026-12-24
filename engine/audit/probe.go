package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Verdicts. "no-keys" is deliberately not called "safe": the program may not
// have opened a TLS connection, or may have handed off to a running instance.
const (
	verdictKeys   = "keys-written"
	verdictNoKeys = "no-keys"
)

// ProbeResult is the dynamic finding for one run. It holds counts only.
type ProbeResult struct {
	Command       string         `json:"command"`
	Verdict       string         `json:"verdict"`
	Connections   int            `json:"connections"`
	Labels        map[string]int `json:"labels"`
	FileMode      string         `json:"file_mode,omitempty"`
	Umask         string         `json:"umask,omitempty"`
	OtherReadable bool           `json:"other_readable"`
	ExitCode      int            `json:"exit_code"`
	TimedOut      bool           `json:"timed_out"`
	Notes         []string       `json:"notes,omitempty"`
}

// Labels from RFC 9850, plus the TLS 1.2 CLIENT_RANDOM entry.
var knownLabels = map[string]bool{
	"CLIENT_RANDOM":                   true,
	"CLIENT_EARLY_TRAFFIC_SECRET":     true,
	"EARLY_EXPORTER_SECRET":           true,
	"CLIENT_HANDSHAKE_TRAFFIC_SECRET": true,
	"SERVER_HANDSHAKE_TRAFFIC_SECRET": true,
	"CLIENT_TRAFFIC_SECRET_0":         true,
	"SERVER_TRAFFIC_SECRET_0":         true,
	"EXPORTER_SECRET":                 true,
}

func probe(argv []string, timeout time.Duration) (res ProbeResult, err error) {
	// MkdirTemp creates the directory 0700, so a key log with loose permissions
	// is still unreachable by other users while the probe runs.
	dir, err := os.MkdirTemp("", "keyhole-audit-")
	if err != nil {
		return res, err
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil && err == nil {
			err = fmt.Errorf("key log not removed, delete %s yourself: %w", dir, rmErr)
		}
	}()
	keyPath := filepath.Join(dir, "keys.log")

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), envName+"="+keyPath)
	cmd.WaitDelay = 2 * time.Second // do not hang on pipes held by grandchildren
	isolate(cmd)

	res = ProbeResult{Command: filepath.Base(argv[0]), Verdict: verdictNoKeys, Umask: currentUmask()}
	runErr := cmd.Run()
	res.TimedOut = ctx.Err() == context.DeadlineExceeded
	if cmd.ProcessState == nil {
		return res, fmt.Errorf("could not start %s: %w", argv[0], runErr)
	}
	res.ExitCode = cmd.ProcessState.ExitCode()

	st, statErr := os.Stat(keyPath)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return res, statErr
	}
	if statErr == nil {
		res.FileMode, res.OtherReadable = fileAccess(st)
		f, openErr := os.Open(keyPath)
		if openErr != nil {
			return res, openErr
		}
		defer f.Close()
		var malformed int
		res.Labels, res.Connections, malformed, err = summarise(f)
		if err != nil {
			return res, err
		}
		if len(res.Labels) > 0 {
			res.Verdict = verdictKeys
		}
		if malformed > 0 {
			res.Notes = append(res.Notes, fmt.Sprintf("%d malformed lines ignored", malformed))
		}
	}
	res.Notes = append(res.Notes, diagnose(res, statErr == nil)...)
	return res, nil
}

// summarise counts valid entries per label and distinct client randoms. It
// returns no secret material.
func summarise(r io.Reader) (labels map[string]int, connections, malformed int, err error) {
	labels = map[string]int{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 || !knownLabels[f[0]] || len(f[1]) != 64 || !isHex(f[1]) || !isHex(f[2]) {
			malformed++
			continue
		}
		labels[f[0]]++
		seen[strings.ToLower(f[1])] = true
	}
	return labels, len(seen), malformed, sc.Err()
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil && s != ""
}

// diagnose explains results that are easy to misread.
func diagnose(r ProbeResult, fileCreated bool) []string {
	var notes []string
	if r.TimedOut {
		notes = append(notes, "stopped at the timeout; normal for desktop apps that keep running")
	}
	if r.Verdict == verdictKeys {
		if r.OtherReadable {
			notes = append(notes, "the key log is readable by other local users under this umask")
		}
		return notes
	}
	if fileCreated {
		notes = append(notes, "the file was created but holds no valid keys: the switch was read, but no handshake was logged")
	} else {
		notes = append(notes, "no file was created: the program ignores the switch, or never initialised TLS")
	}
	if r.ExitCode != 0 && !r.TimedOut {
		notes = append(notes, fmt.Sprintf("the program exited with code %d, so it may not have connected", r.ExitCode))
	}
	return append(notes, "if the app was already running, quit it fully and retry: a second launch hands off to the first and loses the variable")
}

func sortedKeys(m map[string]int) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
