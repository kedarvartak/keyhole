package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var (
	random = strings.Repeat("ab", 32)
	secret = strings.Repeat("cd", 32)
)

// The test binary doubles as the program under audit.
func TestMain(m *testing.M) {
	switch os.Getenv("AUDIT_FAKE_APP") {
	case "logs":
		line := "# comment\nCLIENT_TRAFFIC_SECRET_0 " + random + " " + secret + "\n"
		if os.WriteFile(os.Getenv(envName), []byte(line), 0o600) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case "loose":
		p := os.Getenv(envName)
		line := "CLIENT_RANDOM " + random + " " + secret + "\n"
		if os.WriteFile(p, []byte(line), 0o600) != nil || os.Chmod(p, 0o644) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case "ignores":
		os.Exit(3)
	case "hangs":
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func probeFake(t *testing.T, mode string, timeout time.Duration) ProbeResult {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("AUDIT_FAKE_APP", mode)
	r, err := probe([]string{os.Args[0]}, timeout)
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(tmp, "keyhole-audit-*")); len(left) != 0 {
		t.Errorf("key log left behind: %v", left)
	}
	return r
}

func TestProbeKeysWritten(t *testing.T) {
	r := probeFake(t, "logs", 10*time.Second)
	if r.Verdict != verdictKeys || r.Connections != 1 || r.OtherReadable {
		t.Errorf("got %+v", r)
	}
}

func TestProbeFlagsReadableKeyLog(t *testing.T) {
	r := probeFake(t, "loose", 10*time.Second)
	if r.FileMode != "0644" || !r.OtherReadable {
		t.Errorf("got %+v", r)
	}
}

func TestProbeNoKeysReportsExitCode(t *testing.T) {
	r := probeFake(t, "ignores", 10*time.Second)
	if r.Verdict != verdictNoKeys || r.ExitCode != 3 || !strings.Contains(strings.Join(r.Notes, " "), "code 3") {
		t.Errorf("got %+v", r)
	}
}

func TestProbeTimeout(t *testing.T) {
	start := time.Now()
	r := probeFake(t, "hangs", 300*time.Millisecond)
	if !r.TimedOut || time.Since(start) > 10*time.Second {
		t.Errorf("got %+v after %s", r, time.Since(start))
	}
}

func TestProbeMissingProgram(t *testing.T) {
	if _, err := probe([]string{"/nonexistent/program"}, time.Second); err == nil {
		t.Error("want an error")
	}
}

func TestSummariseRejectsMalformedLines(t *testing.T) {
	in := strings.Join([]string{
		"CLIENT_TRAFFIC_SECRET_0 " + random + " " + secret,
		"SERVER_TRAFFIC_SECRET_0 " + strings.ToUpper(random) + " " + secret,
		"UNKNOWN_LABEL " + random + " " + secret,
		"CLIENT_RANDOM short " + secret,
		"CLIENT_RANDOM " + random + " nothex",
	}, "\n")
	labels, conns, bad, err := summarise(strings.NewReader(in))
	if err != nil || len(labels) != 2 || conns != 1 || bad != 3 {
		t.Errorf("labels=%v conns=%d bad=%d err=%v", labels, conns, bad, err)
	}
}

func TestContainsAcrossChunkBoundary(t *testing.T) {
	for _, pad := range []int{0, 1<<20 - 5, 1<<20 - len(envName), 1 << 20} {
		data := append(bytes.Repeat([]byte("x"), pad), envName...)
		if ok, err := contains(bytes.NewReader(data), []byte(envName)); !ok || err != nil {
			t.Errorf("pad %d: ok=%t err=%v", pad, ok, err)
		}
	}
	if ok, _ := contains(iotest.OneByteReader(strings.NewReader("SSLKEYLOGFIL")), []byte(envName)); ok {
		t.Error("partial string matched")
	}
}

func TestOutputNeverContainsSecrets(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("AUDIT_FAKE_APP", "logs")
	for _, args := range [][]string{{"probe", "--", os.Args[0]}, {"probe", "-json", "--", os.Args[0]}} {
		var out, errw bytes.Buffer
		if code := run(args, &out, &errw); code != 0 {
			t.Fatalf("exit %d: %s", code, errw.String())
		}
		if s := out.String() + errw.String(); strings.Contains(s, random) || strings.Contains(s, secret) {
			t.Errorf("%v leaked key material", args)
		}
	}
}
