package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"golang.org/x/crypto/ssh"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const testKeyPath = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"

// fakeKMS answers GetPublicKey and AsymmetricSign with a local key, as Cloud KMS
// does for a key version with the given algorithm.
type fakeKMS struct {
	kmspb.UnimplementedKeyManagementServiceServer
	key       crypto.Signer
	algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
}

func (f *fakeKMS) GetPublicKey(_ context.Context, req *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
	der, err := x509.MarshalPKIXPublicKey(f.key.Public())
	if err != nil {
		return nil, err
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return &kmspb.PublicKey{
		Pem:       string(p),
		PublicKey: &kmspb.ChecksummedData{Data: p},
		Algorithm: f.algorithm,
		Name:      req.GetName(),
	}, nil
}

func (f *fakeKMS) AsymmetricSign(_ context.Context, req *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
	var sig []byte
	var err error
	switch key := f.key.(type) {
	case *mldsa.PrivateKey:
		if req.GetData() == nil {
			return nil, errors.New("ML-DSA keys sign data, not a digest")
		}
		sig, err = key.Sign(rand.Reader, req.GetData(), nil)
	case ed25519.PrivateKey:
		if req.GetData() == nil {
			return nil, errors.New("EC_SIGN_ED25519 keys sign data, not a digest")
		}
		sig = ed25519.Sign(key, req.GetData())
	case *ecdsa.PrivateKey:
		digest := req.GetDigest().GetSha256()
		if key.Curve == elliptic.P384() {
			digest = req.GetDigest().GetSha384()
		}
		if digest == nil {
			return nil, errors.New("EC keys sign a digest of their hash")
		}
		sig, err = ecdsa.SignASN1(rand.Reader, key, digest)
	default:
		err = errors.New("unsupported key")
	}
	if err != nil {
		return nil, err
	}
	return &kmspb.AsymmetricSignResponse{Signature: sig, Name: req.GetName()}, nil
}

// newFakeKMSSigner returns a signer that uses key through a fake Cloud KMS.
func newFakeKMSSigner(t *testing.T, key crypto.Signer, algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) crypto.Signer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	kmspb.RegisterKeyManagementServiceServer(srv, &fakeKMS{key: key, algorithm: algorithm})
	go srv.Serve(l)
	t.Cleanup(srv.Stop)

	signer, err := newKMSSigner(context.Background(), testKeyPath,
		option.WithEndpoint(l.Addr().String()),
		option.WithoutAuthentication(),
		option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
	)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func newMLDSAKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestKMSKeys(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name      string
		key       crypto.Signer
		algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		keyType   string
	}{
		{"EC_SIGN_P256_SHA256", ecKey, kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, ssh.KeyAlgoECDSA256},
		{"EC_SIGN_P384_SHA384", p384Key, kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384, ssh.KeyAlgoECDSA384},
		{"EC_SIGN_ED25519", edKey, kmspb.CryptoKeyVersion_EC_SIGN_ED25519, ssh.KeyAlgoED25519},
		{"PQ_SIGN_ML_DSA_65", newMLDSAKey(t), kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65, ssh.KeyAlgoMLDSA65},
	} {
		t.Run(tt.name, func(t *testing.T) {
			kmsSigner := newFakeKMSSigner(t, tt.key, tt.algorithm)
			signer := newTestSigner(t, kmsSigner)

			t.Run("is an SSH key of the matching type", func(t *testing.T) {
				if got := signer.PublicKey().Type(); got != tt.keyType {
					t.Errorf("key type = %s, want %s", got, tt.keyType)
				}
			})

			t.Run("logs in to a known host", func(t *testing.T) {
				host := newHostKey(t)
				srv := startServer(t, signer.PublicKey(), []ssh.Signer{host}, []string{ssh.KeyExchangeMLKEM768X25519})
				knownHosts := writeKnownHosts(t, srv.addr, host.PublicKey())

				conn, err := dial(context.Background(), signer, "alice", srv.addr, knownHosts, false)
				if err != nil {
					t.Fatal(err)
				}
				conn.Close()
			})

			t.Run("signs through the agent", func(t *testing.T) {
				client := startAgent(t, kmsSigner)
				data := []byte("session data")

				sig, err := client.Sign(signer.PublicKey(), data)
				if err != nil {
					t.Fatal(err)
				}
				if err := signer.PublicKey().Verify(data, sig); err != nil {
					t.Errorf("signature does not verify: %s", err)
				}
			})
		})
	}
}

func TestParsePKCS8SignerReadsKeyTypes(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		key     crypto.Signer
		keyType string
	}{
		{"ecdsa", ecKey, ssh.KeyAlgoECDSA256},
		{"ml-dsa-65", newMLDSAKey(t), ssh.KeyAlgoMLDSA65},
	} {
		t.Run(tt.name, func(t *testing.T) {
			der, err := x509.MarshalPKCS8PrivateKey(tt.key)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := parsePKCS8Signer(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
			if err != nil {
				t.Fatal(err)
			}
			if got := newTestSigner(t, signer).PublicKey().Type(); got != tt.keyType {
				t.Errorf("key type = %s, want %s", got, tt.keyType)
			}
		})
	}
}

func TestLoadSignerReadsFileNamedLikeProjects(t *testing.T) {
	t.Chdir(t.TempDir())
	der, err := x509.MarshalPKCS8PrivateKey(newECDSAKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("projects_key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := loadSigner(context.Background(), "projects_key.pem"); err != nil {
		t.Errorf("did not read the file as a local key: %v", err)
	}
}
