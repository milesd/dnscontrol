package powershell

import (
	"io"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/backend"
	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/utils"
)

func Test_streamReader(t *testing.T) {
	const boundary = "$gorillaABCDEFGHIJKL$"
	tests := []struct {
		name    string
		stream  io.Reader
		want    string
		wantErr bool
	}{
		{
			name:   "windows line ending",
			stream: strings.NewReader("hello\r\n" + boundary + "\r\n"),
			want:   "hello\r\n",
		},
		{
			name:   "unix line ending",
			stream: strings.NewReader("hello\n" + boundary + "\n"),
			want:   "hello\n",
		},
		{
			name:   "no output",
			stream: strings.NewReader(boundary + "\r\n"),
			want:   "",
		},
		{
			name:   "one byte per read",
			stream: iotest.OneByteReader(strings.NewReader("line 1\r\nline 2\r\n" + boundary + "\r\n")),
			want:   "line 1\r\nline 2\r\n",
		},
		{
			name:   "large output",
			stream: strings.NewReader(strings.Repeat("x", 100000) + "\n" + boundary + "\n"),
			want:   strings.Repeat("x", 100000) + "\n",
		},
		{
			name:    "stream ends before boundary",
			stream:  strings.NewReader("partial output"),
			want:    "partial output",
			wantErr: true,
		},
		{
			name:    "stream fails before boundary",
			stream:  iotest.ErrReader(io.ErrClosedPipe),
			want:    "",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			var readErr error
			wg := &sync.WaitGroup{}
			wg.Add(1)
			go streamReader(tt.stream, boundary, &got, &readErr, wg)

			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("streamReader did not signal completion")
			}

			if got != tt.want {
				t.Errorf("output = %q, want %q", got, tt.want)
			}
			if (readErr != nil) != tt.wantErr {
				t.Errorf("error = %v, wantErr %v", readErr, tt.wantErr)
			}
		})
	}
}

// newTestShell starts a real PowerShell, or skips the test when none is on
// the PATH. On macOS or Linux, put a script named powershell.exe that runs
// pwsh on the PATH to run these tests.
func newTestShell(t *testing.T) Shell {
	t.Helper()
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("powershell.exe not found on PATH")
	}
	// Stop pwsh on macOS and Linux from printing terminal control codes.
	t.Setenv("TERM", "dumb")
	sh, err := New(&backend.Local{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sh.Exit)
	return sh
}

// executeWithin runs cmd and fails the test if it does not return in time.
func executeWithin(t *testing.T, sh Shell, cmd string) (string, string, error) {
	t.Helper()
	type result struct {
		stdout, stderr string
		err            error
	}
	done := make(chan result, 1)
	go func() {
		stdout, stderr, err := sh.Execute(cmd)
		done <- result{stdout, stderr, err}
	}()
	select {
	case r := <-done:
		return r.stdout, r.stderr, r.err
	case <-time.After(30 * time.Second):
		t.Fatalf("Execute(%q) did not return", cmd)
		return "", "", nil
	}
}

func TestExecuteSurvivesThrow(t *testing.T) {
	sh := newTestShell(t)

	stdout, stderr, err := executeWithin(t, sh, "echo before ; throw 'boom' ; echo after")
	if err == nil || !strings.Contains(stderr, "boom") {
		t.Errorf("throw: err = %v, stderr = %q; want an error mentioning boom", err, stderr)
	}
	if !strings.Contains(stdout, "before") || strings.Contains(stdout, "after") {
		t.Errorf("throw: stdout = %q; want before and not after", stdout)
	}

	// The shell still works, and variables set inside the guard persist.
	if _, _, err := executeWithin(t, sh, "$kept = 'yes'"); err != nil {
		t.Fatal(err)
	}
	stdout, _, err = executeWithin(t, sh, "echo $kept")
	if err != nil || strings.TrimSpace(stdout) != "yes" {
		t.Errorf("after throw: stdout = %q, err = %v; want yes", stdout, err)
	}
}

func TestQuoteArgRoundTrip(t *testing.T) {
	sh := newTestShell(t)
	for _, s := range []string{
		`plain`,
		`it's`,
		"it’s ‘curly’ ‚low‛",
		`$(Write-Output injected) $env:HOME`,
		"back`tick \"double\"",
		`v=spf1 include:_spf.example.com ~all`,
	} {
		stdout, _, err := executeWithin(t, sh, "[Console]::Out.Write("+utils.QuoteArg(s)+")")
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		if stdout != s {
			t.Errorf("QuoteArg(%q) reached PowerShell as %q", s, stdout)
		}
	}
}
