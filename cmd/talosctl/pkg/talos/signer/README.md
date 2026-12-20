# External client keys

Build the optional PKCS#11 backend on Linux:

```sh
CGO_ENABLED=1 go build -tags=pkcs11 -o talosctl ./cmd/talosctl
```

By default, the backend uses the system p11-kit proxy and its registered
PKCS#11 modules. Set `TALOS_PKCS11_MODULE` to an absolute module path if the
proxy is not in the dynamic loader's search path. This is a local client
setting, not a talosconfig setting.

List the available token labels:

```sh
pkcs11-tool --module "${TALOS_PKCS11_MODULE:-p11-kit-proxy.so}" --list-token-slots
```

Import an existing client certificate signed by the Talos CA:

```sh
talosctl config add external --ca ca.pem --crt client.pem --pkcs11-token-label 'YubiKey PIV #12345678'
talosctl config context external
talosctl config endpoint cp1
talosctl config node cp1
talosctl version
```

The token label must be unique among tokens exposed by the module.
The library locates the private key by the public key in the certificate.
RSA and ECDSA keys are supported by the library. The PIN is requested on
the controlling terminal. Any touch policy is enforced by the token itself.
Only the token label is stored in talosconfig alongside the certificate;
no PIN or private key is stored.

Standard builds without CGO or the pkcs11 tag are unchanged and report an
error when external credentials are used.

To request a new client certificate with an existing token key, use an
already authenticated administrator context and the public key in PEM format:

```sh
talosctl -n cp1 config new admin.yaml --public-key max.pub --pkcs11-token-label 'YubiKey PIV #12345678'
```

The client signs a certificate request with the external key. The server
issues a certificate using the existing role and certificate TTL options.
The client stores the token label in the generated configuration locally.
The token label, PIN and private key are not sent to the server.
