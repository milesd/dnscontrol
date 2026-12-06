package powershell

import (
	"io"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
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
