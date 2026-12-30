// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package signer_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/siderolabs/talos/cmd/talosctl/pkg/talos/signer"
	signerapi "github.com/siderolabs/talos/pkg/machinery/api/signer"
)

type fakeSigner struct {
	signerapi.UnimplementedSignerServiceServer

	key     crypto.Signer
	schemes []signerapi.Scheme
	refuse  bool
}

func (s *fakeSigner) GetPublicKey(context.Context, *emptypb.Empty) (*signerapi.PublicKeyResponse, error) {
	der, err := x509.MarshalPKIXPublicKey(s.key.Public())
	if err != nil {
		return nil, err
	}

	return &signerapi.PublicKeyResponse{PubKeyPem: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}, nil
}

func (s *fakeSigner) Sign(_ context.Context, req *signerapi.SignRequest) (*signerapi.SignResponse, error) {
	if s.refuse {
		return nil, status.Error(codes.PermissionDenied, "touch timed out")
	}

	s.schemes = append(s.schemes, req.Scheme)

	hash := map[signerapi.Hash]crypto.Hash{
		signerapi.Hash_HASH_SHA256: crypto.SHA256,
		signerapi.Hash_HASH_SHA384: crypto.SHA384,
		signerapi.Hash_HASH_SHA512: crypto.SHA512,
	}[req.Hash]

	var opts crypto.SignerOpts = hash
	if req.Scheme == signerapi.Scheme_SCHEME_RSA_PSS {
		opts = &rsa.PSSOptions{Hash: hash, SaltLength: rsa.PSSSaltLengthEqualsHash}
	}

	signature, err := s.key.Sign(rand.Reader, req.Digest, opts)

	return &signerapi.SignResponse{Signature: signature}, err
}

func serve(t *testing.T, s *fakeSigner) string {
	t.Helper()

	// t.TempDir can exceed the socket path limit.
	dir, err := os.MkdirTemp("", "signer") //nolint:usetesting
	require.NoError(t, err)

	path := filepath.Join(dir, "s.sock")

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	require.NoError(t, err)

	server := grpc.NewServer()
	signerapi.RegisterSignerServiceServer(server, s)

	go server.Serve(listener) //nolint:errcheck

	t.Cleanup(func() {
		server.Stop()
		os.RemoveAll(dir) //nolint:errcheck
	})

	return "unix://" + path
}

func testKeys(t *testing.T) map[string]crypto.Signer {
	t.Helper()

	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return map[string]crypto.Signer{"P-256": p256, "P-384": p384, "RSA-2048": rsaKey}
}

func handshake(t *testing.T, key crypto.Signer) error {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"node"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	caDER, err := x509.CreateCertificate(rand.Reader, template, template, caKey.Public(), caKey)
	require.NoError(t, err)

	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	pool := x509.NewCertPool()
	pool.AddCert(ca)

	clientDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: template.NotBefore, NotAfter: template.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, key.Public(), caKey)
	require.NoError(t, err)

	clientConn, serverConn := net.Pipe()
	serverErr := make(chan error, 1)

	go func() {
		defer serverConn.Close() //nolint:errcheck

		serverErr <- tls.Server(serverConn, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{caDER}, PrivateKey: caKey}},
			ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13,
		}).HandshakeContext(t.Context())
	}()

	client := tls.Client(clientConn, &tls.Config{
		RootCAs: pool, ServerName: "node", Certificates: []tls.Certificate{{Certificate: [][]byte{clientDER}, PrivateKey: key}},
	})

	clientErr := client.HandshakeContext(t.Context())
	if clientErr != nil {
		clientConn.Close() //nolint:errcheck

		<-serverErr

		return clientErr
	}

	go client.Read(make([]byte, 1)) //nolint:errcheck

	return <-serverErr
}

func TestSigner(t *testing.T) {
	t.Parallel()

	for name, key := range testKeys(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := &fakeSigner{key: key}

			s, err := signer.Dial(t.Context(), serve(t, fake))
			require.NoError(t, err)

			defer s.Close() //nolint:errcheck

			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, s)
			require.NoError(t, err)

			csr, err := x509.ParseCertificateRequest(der)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())

			require.NoError(t, handshake(t, s))

			if name == "RSA-2048" {
				assert.Equal(t, []signerapi.Scheme{signerapi.Scheme_SCHEME_RSA_PKCS1V15, signerapi.Scheme_SCHEME_RSA_PSS}, fake.schemes)
			} else {
				assert.Equal(t, []signerapi.Scheme{signerapi.Scheme_SCHEME_ECDSA, signerapi.Scheme_SCHEME_ECDSA}, fake.schemes)
			}
		})
	}
}

func TestSignerFailures(t *testing.T) {
	t.Parallel()

	keys := testKeys(t)

	_, err := signer.Dial(t.Context(), "tcp://127.0.0.1:1")
	require.ErrorContains(t, err, "unix://")

	_, err = signer.Dial(t.Context(), "unix:///nonexistent/signer.sock")
	require.ErrorContains(t, err, "/nonexistent/signer.sock")

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	_, err = signer.Dial(t.Context(), serve(t, &fakeSigner{key: edKey}))
	require.ErrorContains(t, err, "unsupported key type")

	refusing, err := signer.Dial(t.Context(), serve(t, &fakeSigner{key: keys["P-256"], refuse: true}))
	require.NoError(t, err)
	require.ErrorContains(t, handshake(t, refusing), "touch timed out")
}
