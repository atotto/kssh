package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"
)

// pqKexAlgos are the post-quantum key exchange algorithms. They are hybrid
// with a classical one, as SSH defines no pure post-quantum key exchange.
var pqKexAlgos = []string{ssh.KeyExchangeMLKEM768X25519}

func run(ctx context.Context, signer ssh.Signer, user, host string, port int, knownHostsPath string, pqKex bool) error {
	hostport := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dial(ctx, signer, user, hostport, knownHostsPath, pqKex)
	if err != nil {
		return err
	}
	defer conn.Close()

	if w := kexWarning(conn); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}

	defer context.AfterFunc(ctx, func() { conn.Close() })()
	return shell(conn)
}

// Timeouts of dial. ssh.ClientConfig.Timeout covers only the TCP connection,
// so the handshake and authentication have a deadline of their own.
var (
	connectTimeout   = 5 * time.Second
	handshakeTimeout = 30 * time.Second
)

// dial connects to hostport and authenticates with signer.
// The host key must be in the known_hosts file at knownHostsPath.
// With pqKex, it uses only post-quantum key exchange algorithms.
func dial(ctx context.Context, signer ssh.Signer, user, hostport, knownHostsPath string, pqKex bool) (*ssh.Client, error) {
	hostKeyCallback, hostKeyAlgos, err := hostKeyConfig(knownHostsPath, hostport)
	if err != nil {
		return nil, err
	}

	config := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(signer),
		},
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: hostKeyAlgos,
	}
	if pqKex {
		config.KeyExchanges = pqKexAlgos
	}

	conn, err := handshake(ctx, hostport, config)
	if err != nil {
		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) && len(keyErr.Want) == 0 {
			return nil, fmt.Errorf("cannot connect %v: host key is not in %s; add it with ssh-keyscan or ssh: %v", hostport, knownHostsPath, err)
		}
		var negErr *ssh.AlgorithmNegotiationError
		if pqKex && errors.As(err, &negErr) && negErr.What == "key exchange" {
			return nil, fmt.Errorf("cannot connect %v: the server does not support post-quantum key exchange: %v", hostport, err)
		}
		return nil, fmt.Errorf("cannot connect %v: %w", hostport, err)
	}
	return conn, nil
}

// handshake connects to hostport, and stops when ctx is done or the
// handshake takes longer than handshakeTimeout.
func handshake(ctx context.Context, hostport string, config *ssh.ClientConfig) (*ssh.Client, error) {
	d := net.Dialer{Timeout: connectTimeout}
	nc, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()

	nc.SetDeadline(time.Now().Add(handshakeTimeout))
	c, chans, reqs, err := ssh.NewClientConn(nc, hostport, config)
	if err != nil {
		nc.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	nc.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// kexWarning returns a warning when conn did not use a post-quantum key
// exchange, or "" when it did.
func kexWarning(conn *ssh.Client) string {
	m, ok := conn.Conn.(ssh.AlgorithmsConnMetadata)
	if !ok {
		return ""
	}
	kex := m.Algorithms().KeyExchange
	if slices.Contains(pqKexAlgos, kex) {
		return ""
	}
	return fmt.Sprintf("warning: key exchange %s is not post-quantum; the session could be recorded and decrypted later. Use -pq-kex to refuse such servers.", kex)
}

// hostKeyConfig returns a callback that checks host keys against the
// known_hosts file, and the host key algorithms of the keys known for
// hostport. Asking the server for those algorithms first keeps it from
// presenting another type of host key that the file does not have.
func hostKeyConfig(path, hostport string) (ssh.HostKeyCallback, []string, error) {
	if path == "" {
		return nil, nil, errors.New("known_hosts file is not set")
	}
	callback, err := knownhosts.New(path)
	if err != nil {
		return nil, nil, fmt.Errorf("known_hosts: %v", err)
	}

	// knownhosts has no lookup API; checking a key that matches no line
	// returns the known keys for the host in KeyError.Want.
	var keyErr *knownhosts.KeyError
	if err := callback(hostport, stringAddr(hostport), probeKey{}); !errors.As(err, &keyErr) {
		return callback, nil, nil
	}

	var algos []string
	for _, k := range keyErr.Want {
		for _, algo := range hostKeyAlgorithms(k.Key.Type()) {
			if !slices.Contains(algos, algo) {
				algos = append(algos, algo)
			}
		}
	}
	return callback, algos, nil
}

func hostKeyAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{keyType}
}

type stringAddr string

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return string(a) }

// probeKey is a public key that never matches a known_hosts line.
type probeKey struct{}

func (probeKey) Type() string                        { return "kssh-probe" }
func (probeKey) Marshal() []byte                     { return []byte("kssh-probe") }
func (probeKey) Verify([]byte, *ssh.Signature) error { return errors.New("probe key") }

// shell opens an interactive shell on conn with the local terminal.
func shell(conn *ssh.Client) error {
	session, err := conn.NewSession()
	if err != nil {
		return fmt.Errorf("cannot open new session: %v", err)
	}
	defer session.Close()

	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return fmt.Errorf("terminal make raw: %s", err)
	}
	defer term.Restore(fd, state)

	w, h, err := term.GetSize(fd)
	if err != nil {
		return fmt.Errorf("terminal get size: %s", err)
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}

	termType := os.Getenv("TERM")
	if termType == "" {
		termType = "xterm-256color"
	}
	if err := session.RequestPty(termType, h, w, modes); err != nil {
		return fmt.Errorf("session xterm: %s", err)
	}

	session.Stdout = os.Stdout
	session.Stderr = os.Stderr
	session.Stdin = os.Stdin

	if err := session.Shell(); err != nil {
		return fmt.Errorf("session shell: %s", err)
	}

	if err := session.Wait(); err != nil {
		return fmt.Errorf("ssh: %w", err)
	}
	return nil
}

// exitCode returns the exit status for the result of run in the same way
// as ssh: the status of the remote shell, or 255 when kssh itself fails.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var e *ssh.ExitError
	if errors.As(err, &e) {
		return e.ExitStatus()
	}
	return 255
}
