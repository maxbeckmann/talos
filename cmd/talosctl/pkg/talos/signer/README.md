# External client keys

`talosctl` can authenticate with a private key it never sees, such as one on a
hardware token. A separate signer program holds the key and implements the
[signer API](../../../../../api/signer/signer.proto) on a Unix socket.
`talosctl` does not start the signer.

Issue a client certificate for the signer's key, using an existing admin context:

```sh
talosctl -n cp1 config new admin.yaml --signer unix:///run/user/1000/talos-signer.sock
```

The signer signs a certificate request, and the node returns only a certificate.
The node must support certificate requests. Otherwise, sign a certificate with
the Talos CA and import it:

```sh
talosctl config add external --ca ca.pem --crt client.pem --signer unix:///run/user/1000/talos-signer.sock
```

The talosconfig stores the certificate and the signer address, but no private key.

RSA and ECDSA keys are supported. Any process that can open the socket can use
the key, so restrict the socket to its owner.
