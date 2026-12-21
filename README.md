# satp521d1-rs

Rust library for the satp521d1 curve, y² = x³ − 3x + 167884 over
p = 2^521 − 1: keys, Schnorr signatures, MuSig2 and ECDH, as specified in
[bip-satp521d1-tapscript](https://github.com/epochbtc/bips/blob/four-schemes/bip-satp521d1-tapscript.md).

> [!WARNING]
> **Research code.** Unaudited, and the drafts it implements can change
> incompatibly. Never use it to secure funds.

| Crate | What it is |
| --- | --- |
| `satp521d1` | Safe API: `SecretKey`, `PublicKey`, `Keypair`, `Signature`, `musig`, `ecdh` |
| `satp521d1-sys` | FFI to [libsatp521d1](https://github.com/epochbtc/libsatp521d1), vendored and compiled with `cc` |
| `cross-bench` | Benchmarks against [libp521-rs](https://github.com/darioAnongba/libp521-rs), [Roasbeef/libp521](https://github.com/Roasbeef/libp521) and BIP 340 |

## Try it

```rust
use satp521d1::{Keypair, PublicKey};

fn main() -> Result<(), satp521d1::Error> {
    let keypair = Keypair::generate()?;
    let sig = keypair.sign(b"any length message")?; // fresh aux randomness
    let pk = PublicKey::from_bytes(&keypair.public_key().to_bytes())?;
    pk.verify(b"any length message", &sig)
}
```

Keys are 66 bytes: the x coordinate with the parity of y in bit 7 of
byte 0. Signatures are 132 bytes, R then s. Messages can be any length.
`Keypair::sign_with_aux` takes the 32 bytes of auxiliary randomness
explicitly; with a fixed value it reproduces the BIP's test vectors, which
`satp521d1/tests/vectors.rs` checks.

MuSig2 follows BIP 327 with satp521d1's tags; see the example in
[`musig.rs`](satp521d1/src/musig.rs). A `SecretNonce` cannot be copied, and
signing consumes it.

The C library is vendored at the commit in
`satp521d1-sys/depend/libsatp521d1/REVISION`. To update it, run
`scripts/vendor-libsatp521d1.sh <checkout> <commit>`. CI checks that the
vendored files match that commit.

## Test

```sh
cargo test --release --workspace
```

## Benchmarks

`cross-bench` runs the same operations, on the same synthetic keys and
message, in each library. The Cross-bench workflow runs it on GitHub's x86
and ARM runners and writes the table to the job summary:

```sh
cargo bench -p cross-bench --bench compare
(cd cross-bench/go && go test -run '^$' -bench . -count 3) > go.txt
scripts/compare.py target/criterion go.txt
```

The libraries do not implement the same scheme. libp521-rs (draft 4) and
Roasbeef/libp521 (draft 6) sign over NIST P-521 with SHAKE256; satp521d1
uses its own curve and tagged SHA-256. The operations are the same shape,
so the cost comparison holds, but the outputs are not interchangeable.

## License

MIT. The vendored C library is MIT as well (`satp521d1-sys/depend/libsatp521d1/COPYING`).
