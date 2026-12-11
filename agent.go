package main

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh/agent"
)

const agentScript = `SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;
SSH_AGENT_PID=%d; export SSH_AGENT_PID;
echo Agent pid %d;
`

// runAgent serves signer as ssh-agent until ctx is done.
//
// With args, it runs the command with SSH_AUTH_SOCK and SSH_AGENT_PID set,
// stops when the command exits, and returns the exit code of the command.
// Without args, it writes the shell commands to set them to stdout.
//
// When socket is "", it uses $XDG_RUNTIME_DIR/kssh-agent.sock, or a new
// temporary directory. A command always gets a new temporary directory, so
// that commands can run at the same time.
func runAgent(ctx context.Context, signer crypto.Signer, socket string, args []string, stdout io.Writer) (int, error) {
	if socket == "" {
		if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" && len(args) == 0 {
			socket = filepath.Join(dir, "kssh-agent.sock")
		} else {
			dir, err := os.MkdirTemp("", "kssh-")
			if err != nil {
				return 0, err
			}
			defer os.RemoveAll(dir)
			socket = filepath.Join(dir, fmt.Sprintf("agent.%d", os.Getpid()))
		}
	}

	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: signer, Comment: "kssh"}); err != nil {
		return 0, err
	}

	l, err := listenAgent(socket)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- serveAgent(ctx, l, keyring) }()

	pid := os.Getpid()
	if len(args) == 0 {
		fmt.Fprintf(stdout, agentScript, socket, pid, pid)
		return 0, <-served
	}

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(commandEnv(os.Environ()),
		"SSH_AUTH_SOCK="+socket,
		fmt.Sprintf("SSH_AGENT_PID=%d", pid),
	)
	if err := cmd.Start(); err != nil {
		return 0, err
	}

	exited := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			// Let the command stop by itself before the agent goes away.
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				cmd.Process.Kill()
			}
		case <-exited:
		}
	}()
	err = cmd.Wait()
	close(exited)
	cancel()
	if serr := <-served; serr != nil {
		log.Printf("agent: %s", serr)
	}
	return commandExitCode(err)
}

// commandEnv returns env without the service account key, which can call
// Cloud KMS by itself.
func commandEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		if !strings.HasPrefix(kv, "GCLOUD_SERVICE_KEY=") {
			out = append(out, kv)
		}
	}
	return out
}

// commandExitCode returns the exit code of a command in the same way as a shell.
func commandExitCode(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return 0, err
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return exitErr.ExitCode(), nil
}

// listenAgent creates a unix socket at path that only the owner can use.
func listenAgent(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, fmt.Errorf("an agent is already listening on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}

	old := setUmask(0177)
	defer setUmask(old)
	return net.Listen("unix", path)
}

// serveAgent serves a until ctx is done. The socket file is removed on return.
func serveAgent(ctx context.Context, l net.Listener, a agent.Agent) error {
	go func() {
		<-ctx.Done()
		l.Close()
	}()

	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer conn.Close()
			if err := agent.ServeAgent(a, conn); err != nil && err != io.EOF {
				log.Printf("agent: %s", err)
			}
		}()
	}
}
