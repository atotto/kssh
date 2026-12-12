package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type testServer struct {
	addr string
}

// startServer runs an SSH server that accepts userKey and offers hostKeys.
// kexAlgos limits the key exchange algorithms when it is not empty.
func startServer(t *testing.T, userKey ssh.PublicKey, hostKeys []ssh.Signer, kexAlgos []string) *testServer {
	t.Helper()
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), userKey.Marshal()) {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	config.KeyExchanges = kexAlgos
	for _, k := range hostKeys {
		config.AddHostKey(k)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				conn, chans, reqs, err := ssh.NewServerConn(c, config)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					go serveSession(ch)
				}
			}()
		}
	}()
	return &testServer{addr: l.Addr().String()}
}

// serveSession runs "exit N" requested by exec and returns the status N.
func serveSession(newCh ssh.NewChannel) {
	if newCh.ChannelType() != "session" {
		newCh.Reject(ssh.UnknownChannelType, "only session")
		return
	}
	ch, reqs, err := newCh.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	for req := range reqs {
		var exec struct{ Command string }
		var status uint32
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &exec) != nil {
			req.Reply(false, nil)
			continue
		}
		if _, err := fmt.Sscanf(exec.Command, "exit %d", &status); err != nil {
			req.Reply(false, nil)
			continue
		}
		req.Reply(true, nil)
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
		return
	}
}

func newHostKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return newTestSigner(t, key)
}

// writeKnownHosts writes a known_hosts file that has keys for addr.
func writeKnownHosts(t *testing.T, addr string, keys ...ssh.PublicKey) string {
	t.Helper()
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(knownhosts.Line([]string{knownhosts.Normalize(addr)}, k))
		b.WriteString("\n")
	}
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDialLogsInToKnownHost(t *testing.T) {
	user := newECDSASigner(t)
	host := newHostKey(t)
	srv := startServer(t, user.PublicKey(), []ssh.Signer{host}, nil)
	knownHosts := writeKnownHosts(t, srv.addr, host.PublicKey())

	conn, err := dial(context.Background(), user, "alice", srv.addr, knownHosts, false)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestDialKeyExchange(t *testing.T) {
	user := newECDSASigner(t)
	host := newHostKey(t)
	classicKex := []string{ssh.KeyExchangeCurve25519}

	for _, tt := range []struct {
		name        string
		serverKex   []string
		pqKex       bool
		wantKex     string
		wantWarning bool
		wantErr     string
	}{
		{"uses ML-KEM with a server that supports it", nil, false, ssh.KeyExchangeMLKEM768X25519, false, ""},
		{"warns with a server without post-quantum key exchange", classicKex, false, ssh.KeyExchangeCurve25519, true, ""},
		{"-pq-kex logs in to a server with ML-KEM", nil, true, ssh.KeyExchangeMLKEM768X25519, false, ""},
		{"-pq-kex refuses a server without post-quantum key exchange", classicKex, true, "", false, "does not support post-quantum key exchange"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := startServer(t, user.PublicKey(), []ssh.Signer{host}, tt.serverKex)
			knownHosts := writeKnownHosts(t, srv.addr, host.PublicKey())

			conn, err := dial(context.Background(), user, "alice", srv.addr, knownHosts, tt.pqKex)
			if tt.wantErr != "" {
				if err == nil {
					conn.Close()
					t.Fatal("connected")
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error = %q, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			if got := conn.Conn.(ssh.AlgorithmsConnMetadata).Algorithms().KeyExchange; got != tt.wantKex {
				t.Errorf("key exchange = %s, want %s", got, tt.wantKex)
			}
			w := kexWarning(conn)
			if tt.wantWarning && !strings.Contains(w, tt.wantKex) {
				t.Errorf("warning = %q, want one that names %s", w, tt.wantKex)
			}
			if !tt.wantWarning && w != "" {
				t.Errorf("unexpected warning: %q", w)
			}
		})
	}
}

// startSilentServer accepts TCP connections and never answers.
func startSilentServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	return l.Addr().String()
}

func TestDialStopsWhenCancelled(t *testing.T) {
	user := newECDSASigner(t)
	addr := startSilentServer(t)
	knownHosts := writeKnownHosts(t, addr, newHostKey(t).PublicKey())
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	start := time.Now()
	_, err := dial(ctx, user, "alice", addr, knownHosts, false)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("dial took %v after cancel", d)
	}
}

func TestDialGivesUpOnSilentServer(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = old })
	user := newECDSASigner(t)
	addr := startSilentServer(t)
	knownHosts := writeKnownHosts(t, addr, newHostKey(t).PublicKey())

	done := make(chan error, 1)
	go func() {
		_, err := dial(context.Background(), user, "alice", addr, knownHosts, false)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("connected to a server that does not speak SSH")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dial did not give up")
	}
}

func TestDialRefusesUnknownHost(t *testing.T) {
	user := newECDSASigner(t)
	srv := startServer(t, user.PublicKey(), []ssh.Signer{newHostKey(t)}, nil)
	knownHosts := writeKnownHosts(t, srv.addr)

	_, err := dial(context.Background(), user, "alice", srv.addr, knownHosts, false)
	if err == nil {
		t.Fatal("connected to a host that is not in known_hosts")
	}
	if !strings.Contains(err.Error(), "not in "+knownHosts) {
		t.Errorf("error does not tell that the host is unknown: %s", err)
	}
}

func TestDialRefusesChangedHostKey(t *testing.T) {
	user := newECDSASigner(t)
	srv := startServer(t, user.PublicKey(), []ssh.Signer{newHostKey(t)}, nil)
	knownHosts := writeKnownHosts(t, srv.addr, newHostKey(t).PublicKey())

	if _, err := dial(context.Background(), user, "alice", srv.addr, knownHosts, false); err == nil {
		t.Fatal("connected to a host whose key differs from known_hosts")
	}
}

func TestDialAsksForTheKnownHostKeyType(t *testing.T) {
	user := newECDSASigner(t)
	ed := newHostKey(t)
	for _, tt := range []struct {
		name  string
		known ssh.Signer
	}{
		{"ecdsa", newECDSASigner(t)},
		{"rsa", newRSASigner(t)},
		{"ed25519", ed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// AddHostKey replaces a key of the same type, so the known key goes last.
			hostKeys := []ssh.Signer{ed, newECDSASigner(t), newRSASigner(t)}
			if tt.known != ed {
				hostKeys = append(hostKeys, tt.known)
			}
			srv := startServer(t, user.PublicKey(), hostKeys, nil)
			knownHosts := writeKnownHosts(t, srv.addr, tt.known.PublicKey())

			conn, err := dial(context.Background(), user, "alice", srv.addr, knownHosts, false)
			if err != nil {
				t.Fatalf("server with several host keys was refused: %s", err)
			}
			conn.Close()
		})
	}
}

func TestExitCodeFollowsSSH(t *testing.T) {
	user := newECDSASigner(t)
	host := newHostKey(t)
	srv := startServer(t, user.PublicKey(), []ssh.Signer{host}, nil)
	knownHosts := writeKnownHosts(t, srv.addr, host.PublicKey())

	remote := func(cmd string) error {
		conn, err := dial(context.Background(), user, "alice", srv.addr, knownHosts, false)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		session, err := conn.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		// shell wraps the error of the session in the same way.
		if err := session.Run(cmd); err != nil {
			return fmt.Errorf("ssh: %w", err)
		}
		return nil
	}
	_, dialErr := dial(context.Background(), user, "alice", srv.addr, writeKnownHosts(t, srv.addr), false)

	for _, tt := range []struct {
		name string
		err  error
		want int
	}{
		{"remote shell exits with 0", remote("exit 0"), 0},
		{"remote shell exits with 3", remote("exit 3"), 3},
		{"remote shell exits with 130", remote("exit 130"), 130},
		{"kssh cannot connect", dialErr, 255},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := exitCode(tt.err); got != tt.want {
				t.Errorf("exit code = %d, want %d (err: %v)", got, tt.want, tt.err)
			}
		})
	}
}
