// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build (!linux && !darwin && !windows) || !cgo || !pkcs11

package signer

import (
	"crypto"
	"errors"
)

// Resolve finds an external signer for the specified public key.
func Resolve(crypto.PublicKey, string) (Signer, error) {
	return nil, errors.New("external signers require a Linux, macOS or Windows talosctl build with CGO_ENABLED=1 and -tags=pkcs11")
}
