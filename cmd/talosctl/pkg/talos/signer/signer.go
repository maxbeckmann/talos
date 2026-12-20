// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

// Package signer resolves external private keys for talosctl.
package signer

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

// Signer is an external signer with a managed lifetime.
type Signer interface {
	crypto.Signer
	io.Closer
}

// FromCertificate resolves the signer for a base64-encoded PEM certificate.
func FromCertificate(crt, tokenLabel string) (Signer, error) {
	data, err := base64.StdEncoding.DecodeString(crt)
	if err != nil {
		return nil, fmt.Errorf("error decoding certificate: %w", err)
	}

	for {
		var block *pem.Block

		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no client certificate found")
		}

		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("error parsing client certificate: %w", err)
			}

			return Resolve(cert.PublicKey, tokenLabel)
		}
	}
}
