# External client keys

Build the optional PKCS#11 backend on Linux or macOS with a native C compiler:

```sh
CGO_ENABLED=1 go build -tags=pkcs11 -o talosctl ./cmd/talosctl
```

On Windows, with a compatible C compiler available in `PATH`, use PowerShell:

```powershell
$env:CGO_ENABLED = "1"
go build -tags=pkcs11 -o talosctl.exe ./cmd/talosctl
```

On Linux the backend defaults to the system p11-kit proxy and its registered
PKCS#11 modules. Set `TALOS_PKCS11_MODULE` to an absolute module path to
override the default. On macOS and Windows, this setting is required and
must point to an installed PKCS#11 module for the binary's architecture.
It is a local client setting, not a talosconfig setting. For example, on
macOS and Windows respectively:

```sh
export TALOS_PKCS11_MODULE=/path/to/module.dylib
```

```powershell
$env:TALOS_PKCS11_MODULE = 'C:\path\to\module.dll'
```

List the available token labels (on Linux or macOS):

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

Standard builds without CGO or the pkcs11 tag, and builds for unsupported
operating systems, are unchanged and report an error when external
credentials are used.
