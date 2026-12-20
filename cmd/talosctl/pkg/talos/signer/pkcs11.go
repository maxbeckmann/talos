// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build linux && cgo && pkcs11

package signer

import (
	"crypto"
	"errors"
	"fmt"
	"os"

	"github.com/letsencrypt/pkcs11key/v4"
	"golang.org/x/term"
)

type tokenSigner struct {
	*pkcs11key.Key
}

func (s *tokenSigner) Close() error {
	return s.Destroy()
}

// Resolve finds an external signer for the specified public key.
func Resolve(publicKey crypto.PublicKey, tokenLabel string) (Signer, error) {
	if tokenLabel == "" {
		return nil, errors.New("PKCS#11 token label is required")
	}

	module := os.Getenv("TALOS_PKCS11_MODULE")
	if module == "" {
		module = "p11-kit-proxy.so"
	}

	pin, err := readPIN(tokenLabel)
	if err != nil {
		return nil, err
	}

	defer clear(pin)

	key, err := pkcs11key.New(module, tokenLabel, string(pin), publicKey)
	if err != nil {
		return nil, fmt.Errorf("error opening PKCS#11 signer: %w", err)
	}

	return &tokenSigner{Key: key}, nil
}

func readPIN(label string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("PKCS#11 PIN requires a terminal: %w", err)
	}

	defer tty.Close() //nolint:errcheck

	_, err = fmt.Fprintf(tty, "PIN for PKCS#11 token %q: ", label)
	if err != nil {
		return nil, err
	}

	pin, err := term.ReadPassword(int(tty.Fd()))

	fmt.Fprintln(tty) //nolint:errcheck

	return pin, err
}
