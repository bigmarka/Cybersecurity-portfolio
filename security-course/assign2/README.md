# 02 · Curve25519 and RSA

Course identifier placeholder: `<_your_string_>`.

`ecdh_assign_2` derives keys from a Curve25519 exchange. `rsa_assign_2` generates RSA keys and implements encryption, decryption, signing, and signature verification for this lab. The benchmark compares standard and Chinese Remainder Theorem (CRT) decryption.

## Build

A C compiler, Make, GMP, and libsodium development headers are required. On Linux, run `make`. On macOS with Homebrew dependencies:

```sh
gmp_prefix="$(brew --prefix gmp)"
sodium_prefix="$(brew --prefix libsodium)"
make CPPFLAGS="-I$gmp_prefix/include -I$sodium_prefix/include" \
    LDFLAGS="-L$gmp_prefix/lib -L$sodium_prefix/lib"
```

## Reproduce with synthetic input

```sh
umask 077
./ecdh_assign_2 -n '<_your_string_>' -o ecdh_demo.txt
printf '%s\n' 'Synthetic portfolio message' > demo-message.txt

./rsa_assign_2 -g 2048
./rsa_assign_2 -e -i demo-message.txt -o out.enc -k public_2048.key
./rsa_assign_2 -d -i out.enc -o out.txt -k private_2048.key
cmp demo-message.txt out.txt
./rsa_assign_2 -s -i demo-message.txt -o out.sig -k private_2048.key
./rsa_assign_2 -v out.sig -i demo-message.txt -k public_2048.key
```

The decrypted output should match the input, and signature verification should print `VALID`. The ECDH output includes derived key material. Replace `<_your_string_>` in the `-n` argument with at least eight synthetic decimal digits before running the demo.

To compare decryption methods across the supported key sizes, run `./rsa_assign_2 -a performance.txt -i demo-message.txt`.
