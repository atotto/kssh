[![kssh](https://snapcraft.io/kssh/badge.svg)](https://snapcraft.io/kssh)
# SSH client with Google Cloud KMS

debian package:

    $ 

snap:

    $ snap install kssh --classic

or install:

    $ go get github.com/atotto/kssh

You can set Google Cloud KMS resource ID:

    $ export KSSH_KEY_PATH=projects/[PROJECT_ID]/locations/[LOCATION]/keyRings/[KEY_RING]/cryptoKeys/[KEY]/cryptoKeyVersions/[VERSION]

Supported Cloud KMS algorithm:

- EC_SIGN_P256_SHA256


## authorized_key

Print public key:

    $ kssh --authorized_key
    ecdsa-sha2-nistp256 AAAAzzz

You can copy the public key to ~/.ssh/authorized_keys in your home directory on the remote machine.

## ssh login

    $ kssh username@hostname

## ssh-agent

Run a command with the agent. The agent stops when the command exits:

    $ kssh -agent git push
    $ kssh -agent -- ssh -A username@hostname

Or start the agent and set the environment variables in another shell:

    $ kssh -agent
    SSH_AUTH_SOCK=/run/user/1000/kssh-agent.sock; export SSH_AUTH_SOCK;
    SSH_AGENT_PID=12345; export SSH_AGENT_PID;
    echo Agent pid 12345;

The agent runs in the foreground until SIGINT or SIGTERM.
It listens on the socket given by `-a`, or `$XDG_RUNTIME_DIR/kssh-agent.sock`, or one in a temporary directory.
A command always gets a socket in a new temporary directory.

`ssh-add` works as with ssh-agent: `ssh-add -D` removes the Cloud KMS key from the agent until it restarts.

## usage

    $ kssh --help
