# 01 · Mutual TLS with OpenSSL

Course identifier placeholder: `<_your_string_>`.

The client and server use TLS 1.2 and authenticate using certificates signed by a local CA. After the handshake, the server checks credentials in an application message. A second client presents a certificate from a separate CA to exercise the server's rejection path.

## Build

A C compiler, Make, and OpenSSL development headers are required. On Linux, run `make`. On macOS with Homebrew OpenSSL:

```sh
openssl_prefix="$(brew --prefix openssl@3)"
make CPPFLAGS="-I$openssl_prefix/include" LDFLAGS="-L$openssl_prefix/lib"
```

## Generate lab certificates

Run from this directory. The trusted CA signs the server and regular client certificates. The separate CA signs the untrusted test certificate.

```sh
(
  set -e
  umask 077

  openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
    -subj '/CN=Lab Trusted CA' -keyout ca.key -out ca.crt
  openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
    -subj '/CN=Lab Untrusted CA' -keyout rogue_ca.key -out rogue_ca.crt

  for role in server client rclient; do
    openssl req -new -newkey rsa:2048 -nodes \
      -subj "/CN=$role" -keyout "$role.key" -out "$role.csr"
    issuer=ca
    if [ "$role" = rclient ]; then
      issuer=rogue_ca
    fi
    openssl x509 -req -in "$role.csr" -CA "$issuer.crt" -CAkey "$issuer.key" \
      -CAcreateserial -days 7 -out "$role.crt"
  done
)
```

## Run the demo

In Bash, choose a disposable password without spaces or XML delimiters:

```bash
export DEMO_TLS_USERNAME=demo
read -rsp 'Demo password: ' DEMO_TLS_PASSWORD
printf '\n'
export DEMO_TLS_PASSWORD
./server 8082
```

In another terminal, run `./client 127.0.0.1 8082` and enter the demo credentials. The trusted client should receive an XML response. With an incorrect password, it should receive `Invalid Message`. Run `./rclient 127.0.0.1 8082` to confirm that the certificate from the untrusted CA is rejected during the handshake.
