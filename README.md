# kssh

SSH authentication without local private keys.

kssh is an SSH client and ssh-agent that signs with a key in Google Cloud KMS.
The private key never leaves KMS, and IAM controls who can sign.
It works with standard OpenSSH servers and with tools that use ssh-agent, such as ssh and git.

## how it works

![Conventional SSH](docs/images/conventional-ssh.svg)

![KMS-backed SSH](docs/images/kms-backed-ssh.svg)

Only signing operations are delegated to KMS,
while the standard SSH authentication protocol
remains unchanged.

## install

Download the deb package for your architecture (amd64, arm64 or armhf) from
[Releases](https://github.com/atotto/kssh/releases) and install it:

    $ sudo apt install ./kssh_*_amd64.deb

To keep the agent running as a systemd user service, install `kssh-agent` too (see [ssh-agent](#ssh-agent)):

    $ sudo apt install ./kssh_*_amd64.deb ./kssh-agent_*_all.deb

Or build it with Go 1.27 or later:

    $ go install github.com/atotto/kssh@latest

## key

Set the Google Cloud KMS resource ID:

    $ export KSSH_KEY_PATH=projects/[PROJECT_ID]/locations/[LOCATION]/keyRings/[KEY_RING]/cryptoKeys/[KEY]/cryptoKeyVersions/[VERSION]

or give it with `-i`, or write it in `~/.config/kssh/config` (`$XDG_CONFIG_HOME/kssh/config`):

    key projects/[PROJECT_ID]/locations/[LOCATION]/keyRings/[KEY_RING]/cryptoKeys/[KEY]/cryptoKeyVersions/[VERSION]

`-i` comes first, then `KSSH_KEY_PATH`, then the config file.
A path that does not start with `projects/` is read as a PKCS#8 PEM private key file.

kssh uses Application Default Credentials, such as `GOOGLE_APPLICATION_CREDENTIALS`.
`GCLOUD_SERVICE_KEY` can hold a service account key JSON instead.

Supported Cloud KMS algorithms:

- EC_SIGN_P256_SHA256, EC_SIGN_P384_SHA384
- EC_SIGN_ED25519
- PQ_SIGN_ML_DSA_44, PQ_SIGN_ML_DSA_65, PQ_SIGN_ML_DSA_87 (post-quantum, see below)

## authorized_key

Print public key:

    $ kssh -authorized_key
    ecdsa-sha2-nistp256 AAAAzzz

You can copy the public key to ~/.ssh/authorized_keys in your home directory on the remote machine.

## ssh login

    $ kssh username@hostname

kssh checks the host key with `~/.ssh/known_hosts` (or the file given by `-known_hosts`).
Add the host key first, for example by logging in once with ssh.

## ssh-agent

Run a command with the agent. The agent stops when the command exits:

    $ kssh -agent git push
    $ kssh -agent -- ssh username@hostname

Or start the agent and set the environment variables in another shell:

    $ kssh -agent
    SSH_AUTH_SOCK=/run/user/1000/kssh-agent.sock; export SSH_AUTH_SOCK;
    SSH_AGENT_PID=12345; export SSH_AGENT_PID;
    echo Agent pid 12345;

The agent runs in the foreground until SIGINT or SIGTERM.
It listens on the socket given by `-a`, or `$XDG_RUNTIME_DIR/kssh-agent.sock`, or one in a temporary directory.
A command always gets a socket in a new temporary directory.

To keep the agent running, install the `kssh-agent` package, write the key in the config file,
and enable the systemd user service:

    $ systemctl --user enable --now kssh-agent

Then use it from `ssh`, `scp` and `git` for some hosts with `IdentityAgent` in `~/.ssh/config`.
See [service](service) for the service and examples of both config files.

`ssh-add` works as with ssh-agent: `ssh-add -D` removes the Cloud KMS key from the agent until it restarts.

Do not forward the agent (`ssh -A`) to hosts you do not trust.
While you are connected, root on the remote host can sign with the Cloud KMS key.
kssh does not support the destination constraints of `ssh-add -h`, nor confirmation with `ssh-add -c`.

## post-quantum cryptography

- Key exchange: `kssh username@hostname` uses `mlkem768x25519-sha256` first. It works with OpenSSH 9.9 or later on the server.
  It is a hybrid of ML-KEM and X25519, and is safe while either of them is.
  When the server does not support it, kssh connects with a classical key exchange and prints a warning.
  With `-pq-kex`, kssh refuses such servers instead:

      $ kssh -pq-kex username@hostname

  With ssh-agent, the key exchange is done by ssh, not by kssh.
- Signature: ML-DSA keys are used as `ssh-mldsa-44`, `ssh-mldsa-65` and `ssh-mldsa-87` of [draft-sfluhrer-ssh-mldsa](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa).
  OpenSSH releases do not support them yet, so they work only with servers that implement the draft, such as ones built with golang.org/x/crypto/ssh.

## usage

    $ kssh -help
