package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func newTestSigner(t *testing.T, key crypto.Signer) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newECDSAKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newRSAKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newECDSASigner(t *testing.T) ssh.Signer { return newTestSigner(t, newECDSAKey(t)) }
func newRSASigner(t *testing.T) ssh.Signer   { return newTestSigner(t, newRSAKey(t)) }

// startAgent runs the agent for key on a socket in a temporary directory and
// returns a client.
func startAgent(t *testing.T, key crypto.Signer) agent.ExtendedAgent {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var out bytes.Buffer
	go func() {
		_, err := runAgent(ctx, key, path, nil, &out)
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	conn := dialSocket(t, path)
	return agent.NewClient(conn)
}

// dialSocket connects to the unix socket at path, waiting for it to appear.
func dialSocket(t *testing.T, path string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.Dial("unix", path)
		if err == nil {
			t.Cleanup(func() { conn.Close() })
			return conn
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAgentListsTheKey(t *testing.T) {
	key := newECDSAKey(t)
	client := startAgent(t, key)

	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Fatalf("got %d keys, want 1", len(keys))
	}
	got := ssh.MarshalAuthorizedKey(keys[0])
	want := ssh.MarshalAuthorizedKey(newTestSigner(t, key).PublicKey())
	if !bytes.Equal(got, want) {
		t.Errorf("listed key = %q, want the authorized_key %q", got, want)
	}
}

func TestAgentSignsWithECDSAKey(t *testing.T) {
	key := newECDSAKey(t)
	pub := newTestSigner(t, key).PublicKey()
	client := startAgent(t, key)
	data := []byte("session data")

	sig, err := client.Sign(pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Errorf("signature does not verify: %s", err)
	}
}

func TestAgentSignsWithRSAKeyInRequestedAlgorithm(t *testing.T) {
	key := newRSAKey(t)
	pub := newTestSigner(t, key).PublicKey()
	client := startAgent(t, key)
	data := []byte("session data")

	for _, tt := range []struct {
		flags agent.SignatureFlags
		want  string
	}{
		{agent.SignatureFlagRsaSha256, ssh.SigAlgoRSASHA2256},
		{agent.SignatureFlagRsaSha512, ssh.SigAlgoRSASHA2512},
	} {
		t.Run(tt.want, func(t *testing.T) {
			sig, err := client.SignWithFlags(pub, data, tt.flags)
			if err != nil {
				t.Fatal(err)
			}
			if sig.Format != tt.want {
				t.Errorf("signature format = %s, want %s", sig.Format, tt.want)
			}
			if err := pub.Verify(data, sig); err != nil {
				t.Errorf("signature does not verify: %s", err)
			}
		})
	}
}

func TestAgentRefusesToSignWithUnknownKey(t *testing.T) {
	client := startAgent(t, newECDSAKey(t))
	other := newECDSASigner(t)

	if _, err := client.Sign(other.PublicKey(), []byte("data")); err == nil {
		t.Error("signed with a key the agent does not hold")
	}
}

func TestAgentCanBeLockedLikeSSHAgent(t *testing.T) {
	client := startAgent(t, newECDSAKey(t))

	if err := client.Lock([]byte("pass")); err != nil {
		t.Fatal(err)
	}
	if keys, _ := client.List(); len(keys) != 0 {
		t.Errorf("locked agent lists %d keys", len(keys))
	}
	if err := client.Unlock([]byte("pass")); err != nil {
		t.Fatal(err)
	}
	if keys, _ := client.List(); len(keys) != 1 {
		t.Errorf("unlocked agent lists %d keys, want 1", len(keys))
	}
}

func TestAgentPrintsShellCommandsWithoutCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sock")
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		_, err := runAgent(ctx, newECDSAKey(t), path, nil, &out)
		done <- err
	}()
	dialSocket(t, path)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if want := "SSH_AUTH_SOCK=" + path + "; export SSH_AUTH_SOCK;"; !strings.Contains(out.String(), want) {
		t.Errorf("output %q does not contain %q", out.String(), want)
	}
	if !strings.Contains(out.String(), "export SSH_AGENT_PID;") {
		t.Errorf("output %q does not set SSH_AGENT_PID", out.String())
	}
}

func TestAgentRunsCommandWithTheAgent(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	var out bytes.Buffer

	// The command checks that the agent is there, then exits with 3.
	code, err := runAgent(context.Background(), newECDSAKey(t), "",
		[]string{"sh", "-c", `test -S "$SSH_AUTH_SOCK" && test -n "$SSH_AGENT_PID" && echo "$SSH_AUTH_SOCK" && exit 3`}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 {
		t.Fatalf("exit code = %d, want 3 from the command", code)
	}

	socket := strings.TrimSpace(out.String())
	if socket == "" {
		t.Fatal("command did not see SSH_AUTH_SOCK")
	}
	if _, err := os.Stat(filepath.Dir(socket)); !os.IsNotExist(err) {
		t.Errorf("temporary directory of the socket is left: %v", err)
	}
}

func TestAgentGivesEachCommandItsOwnSocket(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	var out bytes.Buffer

	if _, err := runAgent(context.Background(), newECDSAKey(t), "", []string{"sh", "-c", `echo "$SSH_AUTH_SOCK"`}, &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); strings.HasPrefix(got, os.Getenv("XDG_RUNTIME_DIR")) {
		t.Errorf("command used the shared socket %s", got)
	}
}

func TestAgentHidesServiceAccountKeyFromCommand(t *testing.T) {
	t.Setenv("GCLOUD_SERVICE_KEY", `{"type":"service_account"}`)

	code, err := runAgent(context.Background(), newECDSAKey(t), filepath.Join(t.TempDir(), "agent.sock"),
		[]string{"sh", "-c", `test -z "${GCLOUD_SERVICE_KEY+set}"`}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Error("command got GCLOUD_SERVICE_KEY")
	}
}

func TestAgentStopsCommandWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	code, err := runAgent(ctx, newECDSAKey(t), filepath.Join(t.TempDir(), "agent.sock"), []string{"sleep", "10"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if want := 128 + 15; code != want {
		t.Errorf("exit code = %d, want %d for SIGTERM", code, want)
	}
}

func TestListenAgentSocketIsOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sock")
	l, err := listenAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Errorf("socket permission = %o, want 600", perm)
	}
}

func TestListenAgentReplacesStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	// Leave the socket file behind as a crashed agent would.
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()

	l, err = listenAgent(path)
	if err != nil {
		t.Fatalf("stale socket was not replaced: %s", err)
	}
	l.Close()
}

func TestListenAgentRefusesSocketInUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sock")
	l, err := listenAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	if l2, err := listenAgent(path); err == nil {
		l2.Close()
		t.Error("listened on a socket another agent is using")
	}
}

func TestListenAgentKeepsNonSocketFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sock")
	if err := os.WriteFile(path, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}

	if l, err := listenAgent(path); err == nil {
		l.Close()
		t.Fatal("listened over a regular file")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "data" {
		t.Errorf("regular file was changed: %q, %v", b, err)
	}
}
