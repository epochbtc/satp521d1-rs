# satp521d1-rs

Rust library for the satp521d1 curve, y² = x³ − 3x + 167884 over
p = 2^521 − 1: keys, Schnorr signatures, MuSig2 and ECDH, as specified in
[bip-satp521d1-tapscript](https://github.com/epochbtc/bips/blob/four-schemes/bip-satp521d1-tapscript.md).

> [!WARNING]
> **Research code.** Unaudited, and the drafts it implements can change
> incompatibly. Never use it to secure funds.

| Crate | What it is |
| --- | --- |
| `satp521d1` | Safe API: `SecretKey`, `PublicKey`, `Keypair`, `Signature`, `musig`, `ecdh`; `compat` mirrors libp521-rs |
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

## libp521-rs compatibility (`compat`)

`satp521d1::compat` has the API of
[libp521-rs](https://github.com/darioAnongba/libp521-rs)'s crate root:
`SigningKey`, `PublicKey`, `Verifier`, `Signature`, `Error`, and
`musig2::{Roster, Reservation, Pending, Session}` with the same methods,
arguments and error variants. Code written for libp521-rs moves over by
changing its `use` lines; `tests/compat.rs` runs libp521-rs's own README and
benchmark code that way. The values do not move over: these are satp521d1
keys and signatures, not packed P-521 ones.

Not covered: `PublicKey::{from_compressed, to_compressed}` (P-521's 67-byte
SEC1 form) and the `hd`, `adaptor`, `batch` and `compact` modules.
`prepare_verifier` exists but precomputes nothing, because satp521d1
verification does not need a per-key table. A `Roster` needs two or more
distinct keys, and signing checks every share, as in libp521-rs. Underneath
it is libsatp521d1's BIP 327 MuSig2, so a roster's aggregate key equals
`musig::KeyAggCache`'s for the same keys.

## Pure-Rust backend (feature `pure`)

`satp521d1::pure` is a second implementation of keys, Schnorr signatures,
key tweaks, ECDH and MuSig2 written in Rust alone
(`#![forbid(unsafe_code)]`, SHA-256 and SHA-512 from `sha2`): `SecretKey`,
`PublicKey` (66-byte compressed keys), `Keypair` and the crate's
`Signature`, with the same `negate`, `add_tweak`, `mul_tweak` and `combine`
as the C-backed types, `pure::ecdh::SharedSecret`, and `pure::musig` with
the same types and methods as `musig`. Only uncompressed keys stay C-only.
It is off by default:

```toml
satp521d1 = { version = "0.1", features = ["pure"] }
```

It gives the same keys, signatures, tweaked keys, shared secrets and MuSig2
aggregate keys, nonces and partial signatures as the C backend, and accepts
and rejects the same signatures, tweaks and encodings;
`satp521d1/tests/pure.rs` checks the BIP vectors, thousands of random keys,
messages and signature mutations, every tweak function on random and edge
tweaks (0, 1, n − 1, n and above, tweaks that give a zero key or infinity)
and ECDH on random pairs against the C, and the field, scalar and half-GCD
arithmetic against big integers. `satp521d1/tests/pure_musig.rs` runs
MuSig2 sessions of one to five signers (with repeated keys and tweaks) in
both backends from the same `session_secrand`, compares every
intermediate byte for byte, mixes pure and C signers in one session, and
compares partial verification, nonce aggregation to infinity and the
parsing of random encodings. Schnorr verification uses the same 2D (half-GCD)
method as the C, with the full-width check as fallback.

Key derivation, signing, secret-key tweaks, ECDH, MuSig2 nonce generation
and partial signing are constant time by
construction: signed fixed-window multiplications (of G from fixed tables;
of the peer's key for ECDH from a per-call table of its first 16 multiples)
whose every table entry is read for every digit, selected with masks, and
complete addition and doubling formulas, so nothing branches on or indexes
by a secret. No tool has verified this in the compiled code, and the
compiler is free to undo it. Verification and public-key tweaks are
variable time; they only see public data. The first call builds tables of
multiples of G (about 0.7 MB) once per process.

Secrets are overwritten with zeros (through `zeroize`) once used, on error
paths too: secret keys and scalars, signing nonces, MuSig2 secret nonces
(held on the heap, so moving one leaves no copy, and wiped by
`partial_sign` before it checks anything), the digit recoding,
selected table entries, accumulator and projective result of the
constant-time multiplications, the powers computed while inverting their Z,
and the hash states and digests that took in a secret (`sha2` is built with
its `zeroize` feature, which clears a hasher when it is dropped). After each
constant-time multiplication the 16 KiB of stack below the caller is
overwritten, to reach copies the compiler spilled there. What may survive:
values held only in registers, copies the compiler makes in the caller's
own frame or leaves behind when it moves a value (Rust gives no hook on a
move), and the shared secret and keys the caller holds until they are
dropped.

On GitHub's runners, signing takes about the same time as the C, and
verification about 1.3× as long; see [Benchmarks](#benchmarks).

## Test

```sh
cargo test --release --workspace --all-features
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

### Results

Median µs per call, from the Cross-bench run of
`main` after [#7](https://github.com/epochbtc/satp521d1-rs/pull/7) (Rust
1.100.1, Go 1.26). libp521-rs is at 848db4d (draft 4), Roasbeef/libp521 at a19d6d2
(draft 6). "Prepared" is libp521-rs with its per-key table of public
multiples (`prepare_verifier`). Signing in libp521-rs and in the Go library
always verifies its own signature, so compare those with
sign+self-verify. MuSig2 is two signers: both nonces, both partial
signatures, aggregation and a final verification. ECDH is one shared
secret from a secret key and a parsed public key; neither other library
offers it.

**AMD EPYC 7763 (x86-64)**

| Operation | satp521d1 C | satp521d1 pure Rust | libp521-rs | libp521-rs prepared | Roasbeef/libp521 (Go) | BIP 340 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| keys/public-key | **76.1** | 81.9 | 199.3 | — | 241.1 | — |
| schnorr/sign | **82.6** | 83.7 | — | — | — | — |
| schnorr/sign+self-verify | **267.0** | 318.1 | 1092.7 | — | 1253.3 | — |
| schnorr/verify | **184.0** | 234.4 | 899.5 | 417.5 | 815.8 | 37.8 |
| schnorr/parse+verify | **199.1** | 256.8 | 923.1 | — | 860.4 | 42.7 |
| musig2/two-party-round | **768.8** | 905.9 | 8475.6 | — | 15434.8 | — |
| ecdh | **266.0** | 441.6 | — | — | — | — |

**Neoverse-N2 (arm64)**

| Operation | satp521d1 C | satp521d1 pure Rust | libp521-rs | libp521-rs prepared | Roasbeef/libp521 (Go) | BIP 340 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| keys/public-key | **71.2** | 74.9 | 170.8 | — | 200.7 | — |
| schnorr/sign | **75.5** | 75.5 | — | — | — | — |
| schnorr/sign+self-verify | **234.6** | 282.6 | 954.0 | — | 1041.7 | — |
| schnorr/verify | **159.0** | 205.8 | 776.0 | 342.5 | 665.0 | 32.2 |
| schnorr/parse+verify | **172.6** | 224.8 | 789.4 | — | 692.0 | 36.6 |
| musig2/two-party-round | **669.1** | 809.4 | 7361.7 | — | 12655.6 | — |
| ecdh | **234.6** | 413.7 | — | — | — | — |

Parse + verify as a multiple of BIP 340 (libsecp256k1 through
rust-secp256k1) on the same runner:

| | EPYC 7763 | Neoverse-N2 |
| --- | ---: | ---: |
| satp521d1 C | 4.67× | 4.71× |
| satp521d1 pure Rust | 6.02× | 6.13× |
| Roasbeef/libp521 (Go) | 20.17× | 18.89× |
| libp521-rs | 21.64× | 21.55× |

Hosted runners are shared machines; repeated runs move by several percent.

The libraries do not implement the same scheme. libp521-rs (draft 4) and
Roasbeef/libp521 (draft 6) sign over NIST P-521 with SHAKE256; satp521d1
uses its own curve and tagged SHA-256. The operations are the same shape,
so the cost comparison holds, but the outputs are not interchangeable.

## License

MIT. The vendored C library is MIT as well (`satp521d1-sys/depend/libsatp521d1/COPYING`).
