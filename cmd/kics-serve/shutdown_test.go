package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// reply is what a posted job got back: an answer, or err when no connection could be made.
type reply struct {
	status int
	body   string
	err    error
}

// served is a server answering on a loopback listener.
type served struct {
	addr     string
	client   *http.Client // a connection of its own for every request
	shutdown context.CancelFunc
	stopped  chan error // what serve returned
}

func serveOnLoopback(t *testing.T, s *server) served {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	stop, shutdown := context.WithCancel(context.Background())
	t.Cleanup(shutdown)
	stopped := make(chan error, 1)
	go func() { stopped <- s.serve(stop, ln) }()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	return served{addr: ln.Addr().String(), client: client, shutdown: shutdown, stopped: stopped}
}

// post sends a job that writes to its own directory and delivers what came back.
func (s served) post(t *testing.T) <-chan reply {
	t.Helper()
	body := `{"path":["/nowhere"],"output-path":"` + t.TempDir() + `"}`
	got := make(chan reply, 1)
	go func() {
		resp, err := s.client.Post("http://"+s.addr+"/scan", "application/json", strings.NewReader(body))
		if err != nil {
			got <- reply{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		got <- reply{status: resp.StatusCode, body: string(b), err: err}
	}()
	return got
}

func receive(t *testing.T, got <-chan reply) reply {
	t.Helper()
	select {
	case r := <-got:
		return r
	case <-time.After(10 * time.Second):
		require.FailNow(t, "no reply in time")
		return reply{}
	}
}

func accepted(s *server) int {
	n := 0
	s.writing.Range(func(_, _ any) bool { n++; return true })
	return n
}

// A shutdown lets the running scan finish and answers it. A job that was waiting for a slot is refused,
// and no new connection is taken.
func TestServeDrains(t *testing.T) {
	finish := make(chan struct{})
	s := oneSlotServer(func(context.Context, job) result {
		<-finish
		return result{ExitCode: 50}
	})
	srv := serveOnLoopback(t, s)

	running := srv.post(t)
	require.Eventually(t, func() bool { return len(s.slots) == 1 }, 10*time.Second, 5*time.Millisecond)
	waiting := srv.post(t)
	require.Eventually(t, func() bool { return accepted(s) == 2 }, 10*time.Second, 5*time.Millisecond)

	srv.shutdown()
	require.Equal(t, http.StatusServiceUnavailable, receive(t, waiting).status)
	require.Eventually(t, func() bool { return receive(t, srv.post(t)).err != nil }, 10*time.Second, 5*time.Millisecond,
		"the listener is still open")
	require.Never(t, func() bool { return len(srv.stopped) > 0 }, 100*time.Millisecond, 10*time.Millisecond,
		"serve returned while a scan was running")

	close(finish)
	got := receive(t, running)
	require.NoError(t, got.err)
	require.Equal(t, http.StatusOK, got.status)
	var res result
	require.NoError(t, json.Unmarshal([]byte(got.body), &res))
	require.Equal(t, result{ExitCode: 50}, res)
	require.Eventually(t, func() bool { return len(srv.stopped) == 1 }, 10*time.Second, 5*time.Millisecond)
	require.NoError(t, <-srv.stopped)
}
