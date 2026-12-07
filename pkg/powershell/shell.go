// Copyright (c) 2017 Gorillalabs. All rights reserved.

package powershell

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/backend"
	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/utils"
)

const newline = "\r\n"

type Shell interface {
	Execute(cmd string) (string, string, error)
	Exit()
}

type shell struct {
	handle backend.Waiter
	stdin  io.Writer
	stdout io.Reader
	stderr io.Reader
}

func New(backend backend.Starter) (Shell, error) {
	handle, stdin, stdout, stderr, err := backend.StartProcess("powershell.exe", "-NoExit", "-Command", "-")
	if err != nil {
		return nil, err
	}

	return &shell{handle, stdin, stdout, stderr}, nil
}

func (s *shell) Execute(cmd string) (string, string, error) {
	if s.handle == nil {
		return "", "", fmt.Errorf("cannot execute commands on closed shells: %s", cmd)
	}

	outBoundary := createBoundary()
	errBoundary := createBoundary()

	// Wrap the command in markers so we know when to stop reading from the
	// pipes. A terminating error (such as throw) skips the rest of the line,
	// so catch it and report it on stderr; otherwise the markers never
	// print and the readers wait forever.
	full := fmt.Sprintf("try { %s } catch { [Console]::Error.WriteLine($_) } ; echo '%s' ; [Console]::Error.WriteLine('%s')%s",
		strings.TrimSpace(cmd), outBoundary, errBoundary, newline)

	_, err := s.stdin.Write([]byte(full))
	if err != nil {
		return "", "", fmt.Errorf("could not send PowerShell command: %s: %w", cmd, err)
	}

	// read stdout and stderr
	var sout, serr string
	var outErr, errErr error

	waiter := &sync.WaitGroup{}
	waiter.Add(2)

	go streamReader(s.stdout, outBoundary, &sout, &outErr, waiter)
	go streamReader(s.stderr, errBoundary, &serr, &errErr, waiter)

	waiter.Wait()

	if err := errors.Join(outErr, errErr); err != nil {
		return sout, serr, fmt.Errorf("PowerShell stopped responding to %s: %w", cmd, err)
	}

	if len(serr) > 0 {
		return sout, serr, fmt.Errorf("%s: %s", serr, cmd)
	}

	return sout, serr, nil
}

func (s *shell) Exit() {
	_, _ = s.stdin.Write([]byte("exit" + newline))

	// if it's possible to close stdin, do so (some backends, like the local one,
	// do support it)
	closer, ok := s.stdin.(io.Closer)
	if ok {
		closer.Close()
	}

	_ = s.handle.Wait()

	s.handle = nil
	s.stdin = nil
	s.stdout = nil
	s.stderr = nil
}

// streamReader reads stream until the output ends with boundary and a line
// ending. It stores the output, minus the boundary, in buffer. If the stream
// ends or fails first, it stores what it read and sets readErr. It always
// calls signal.Done(), so the caller never waits forever on a dead process.
func streamReader(stream io.Reader, boundary string, buffer *string, readErr *error, signal *sync.WaitGroup) {
	defer signal.Done()

	var output strings.Builder
	buf := make([]byte, 4096)
	for {
		read, err := stream.Read(buf)
		output.Write(buf[:read])

		if out, ok := cutBoundary(output.String(), boundary); ok {
			*buffer = out
			return
		}
		if err != nil {
			*buffer = output.String()
			*readErr = fmt.Errorf("reading output: %w", err)
			return
		}
	}
}

// cutBoundary removes boundary and its line ending from the end of output.
// Windows PowerShell ends lines with "\r\n"; PowerShell on macOS and Linux
// uses "\n".
func cutBoundary(output, boundary string) (string, bool) {
	if out, ok := strings.CutSuffix(output, boundary+"\r\n"); ok {
		return out, true
	}
	return strings.CutSuffix(output, boundary+"\n")
}

func createBoundary() string {
	return "$gorilla" + utils.CreateRandomString(12) + "$"
}
