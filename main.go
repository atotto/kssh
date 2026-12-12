package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"

	kms "cloud.google.com/go/kms/apiv1"
	"github.com/atotto/cloudkms"
	"golang.org/x/crypto/ssh"
	"google.golang.org/api/option"
)

var defaultUsername = func() string {
	if cu, err := user.Current(); err == nil {
		return cu.Username
	}
	return os.Getenv("USER")
}()

var defaultKnownHosts = func() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".ssh", "known_hosts")
}()

var (
	username   = flag.String("l", defaultUsername, "Specifies the user to log in as on the remote machine.")
	port       = flag.Int("p", 22, "Port to connect to on the remote host.")
	key        = flag.String("i", "", "Selects a Google Cloud KMS resource ID or a PKCS#8 private key file. Defaults to KSSH_KEY_PATH, then key in the config file.")
	knownHosts = flag.String("known_hosts", defaultKnownHosts, "Verifies the host key with this known_hosts file.")
	pqKex      = flag.Bool("pq-kex", false, "Uses only post-quantum (hybrid) key exchange, and refuses servers without it.")

	printAuthorizedKey = flag.Bool("authorized_key", false, `print authorized_key (public key)
You can copy the public key to ~/.ssh/authorized_keys in your home directory on the remote machine.`)

	agentMode   = flag.Bool("agent", false, "Run as ssh-agent. With a command, run it with the agent and exit with its exit code.")
	agentSocket = flag.String("a", "", "Bind the agent to the unix-domain socket bind_address.")
)

func main() {
	flag.Parse()

	configPath := defaultConfigPath()
	cfg, err := readConfig(configPath)
	if err != nil {
		log.Printf("config: %s", err)
		os.Exit(2)
	}
	path := keyPath(*key, os.Getenv("KSSH_KEY_PATH"), cfg)
	if path == "" {
		if configPath == "" {
			log.Print("no key: give -i or set KSSH_KEY_PATH")
		} else {
			log.Printf("no key: give -i, set KSSH_KEY_PATH, or write \"key <Cloud KMS resource ID>\" in %s", configPath)
		}
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	// After the first signal, the default action is back: a second one
	// kills kssh even if something does not stop on ctx.
	go func() {
		<-ctx.Done()
		stop()
	}()

	// cloudkms does not take ctx here, but gives up within 10 seconds.
	signer, err := loadSigner(ctx, path)
	if err != nil {
		log.Printf("load key: %s", err)
		os.Exit(1)
	}

	s, err := ssh.NewSignerFromSigner(signer)
	if err != nil {
		log.Printf("load signer: %s", err)
		os.Exit(1)
	}

	if *printAuthorizedKey {
		fmt.Printf("%s\n", ssh.MarshalAuthorizedKey(s.PublicKey()))
		return
	}

	if *agentMode {
		code, err := runAgent(ctx, signer, *agentSocket, flag.Args(), os.Stdout)
		if err != nil {
			log.Printf("agent: %s", err)
			os.Exit(1)
		}
		os.Exit(code)
	}

	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	hostname := flag.Arg(0)
	if ss := strings.SplitN(hostname, "@", 2); len(ss) == 2 {
		*username = ss[0]
		hostname = ss[1]
	}

	// run returns soon after a signal, and restores the terminal.
	err = run(ctx, s, *username, hostname, *port, *knownHosts, *pqKex)

	code := exitCode(err)
	var exitErr *ssh.ExitError
	if err == nil || errors.As(err, &exitErr) {
		fmt.Printf("Connection to %s closed.\n", hostname)
	} else {
		log.Print(err)
	}
	os.Exit(code)
}

func loadSigner(ctx context.Context, path string) (crypto.Signer, error) {
	if strings.HasPrefix(path, "projects/") {
		var opts []option.ClientOption
		// GOOGLE_APPLICATION_CREDENTIALS needs no option: the client reads it
		// as Application Default Credentials.
		if credJson := os.Getenv("GCLOUD_SERVICE_KEY"); credJson != "" {
			opts = append(opts, option.WithAuthCredentialsJSON(option.ServiceAccount, []byte(credJson)))
		}
		return newKMSSigner(ctx, path, opts...)
	}

	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parsePKCS8Signer(buf)
}

// newKMSSigner returns a signer for the Cloud KMS key version at path.
func newKMSSigner(ctx context.Context, path string, opts ...option.ClientOption) (crypto.Signer, error) {
	client, err := kms.NewKeyManagementClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return cloudkms.NewSigner(client, path)
}

// parsePKCS8Signer parses a PEM encoded PKCS#8 private key.
func parsePKCS8Signer(buf []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(buf)
	if block == nil {
		return nil, errors.New("failed to decode PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%T cannot sign", key)
	}
	return signer, nil
}
