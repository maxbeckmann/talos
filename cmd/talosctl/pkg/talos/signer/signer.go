// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

// Package signer uses private keys held by an external signer service.
package signer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/emptypb"

	signerapi "github.com/siderolabs/talos/pkg/machinery/api/signer"
)

// Signer is an external signer with a managed lifetime.
type Signer interface {
	crypto.Signer
	io.Closer
}

type remoteSigner struct {
	ctx       context.Context //nolint:containedctx // crypto.Signer has no context, and signing may wait for user presence
	conn      *grpc.ClientConn
	client    signerapi.SignerServiceClient
	publicKey crypto.PublicKey
}

// Dial connects to the signer service listening on a unix:// address.
//
// The context bounds the lifetime of all signing requests.
func Dial(ctx context.Context, address string) (Signer, error) {
	if !strings.HasPrefix(address, "unix://") {
		return nil, fmt.Errorf("signer address %q must use the unix:// scheme", address)
	}

	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy())
	if err != nil {
		return nil, fmt.Errorf("error connecting to signer at %s: %w", address, err)
	}

	s := &remoteSigner{ctx: ctx, conn: conn, client: signerapi.NewSignerServiceClient(conn)}

	if err = s.loadPublicKey(); err != nil {
		return nil, errors.Join(fmt.Errorf("error getting public key from signer at %s: %w", address, err), conn.Close())
	}

	return s, nil
}

func (s *remoteSigner) loadPublicKey() error {
	resp, err := s.client.GetPublicKey(s.ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}

	block, _ := pem.Decode(resp.GetPubKeyPem())
	if block == nil || block.Type != "PUBLIC KEY" {
		return errors.New("expected a PEM-encoded public key")
	}

	if s.publicKey, err = x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return err
	}

	switch s.publicKey.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
		return nil
	default:
		return fmt.Errorf("unsupported key type %T", s.publicKey)
	}
}

// Public implements crypto.Signer.
func (s *remoteSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// Close implements io.Closer.
func (s *remoteSigner) Close() error {
	return s.conn.Close()
}

// Sign implements crypto.Signer.
func (s *remoteSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	hash, err := mapHash(opts.HashFunc())
	if err != nil {
		return nil, err
	}

	pssOpts, isPSS := opts.(*rsa.PSSOptions)
	request := &signerapi.SignRequest{Digest: digest, Hash: hash}

	switch s.publicKey.(type) {
	case *ecdsa.PublicKey:
		request.Scheme = signerapi.Scheme_SCHEME_ECDSA
	case *rsa.PublicKey:
		request.Scheme = signerapi.Scheme_SCHEME_RSA_PKCS1V15

		if isPSS {
			if pssOpts.SaltLength != rsa.PSSSaltLengthEqualsHash && pssOpts.SaltLength != opts.HashFunc().Size() {
				return nil, errors.New("external signers only support RSA-PSS with a salt as long as the hash")
			}

			request.Scheme = signerapi.Scheme_SCHEME_RSA_PSS
		}
	}

	resp, err := s.client.Sign(s.ctx, request)
	if err != nil {
		return nil, fmt.Errorf("external signer: %w", err)
	}

	return resp.GetSignature(), nil
}

func mapHash(hash crypto.Hash) (signerapi.Hash, error) {
	switch hash { //nolint:exhaustive
	case crypto.SHA256:
		return signerapi.Hash_HASH_SHA256, nil
	case crypto.SHA384:
		return signerapi.Hash_HASH_SHA384, nil
	case crypto.SHA512:
		return signerapi.Hash_HASH_SHA512, nil
	default:
		return signerapi.Hash_HASH_UNSPECIFIED, fmt.Errorf("unsupported hash function %v", hash)
	}
}
