//! Raw FFI bindings to libsatp521d1.
//!
//! These mirror `include/satp521d1*.h` of the vendored C library. Every
//! function is `unsafe`; use the `satp521d1` crate for a safe API.

#![no_std]
#![allow(non_camel_case_types)]

use core::ffi::{c_int, c_uchar, c_uint, c_void};

/// Opaque context object.
#[repr(C)]
pub struct satp521d1_context {
    _private: [u8; 0],
}

macro_rules! opaque {
    ($(#[$m:meta])* $name:ident, $len:expr) => {
        $(#[$m])*
        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct $name {
            pub data: [c_uchar; $len],
        }
        impl $name {
            /// An all-zero value, for use as an output buffer.
            pub const fn new() -> Self {
                Self { data: [0; $len] }
            }
        }
        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

opaque!(/// Parsed public key.
    satp521d1_pubkey, 132);
opaque!(/// Secret key with its public key.
    satp521d1_keypair, 198);
opaque!(/// MuSig2 key aggregation cache.
    satp521d1_musig_keyagg_cache, 366);
opaque!(/// MuSig2 secret nonce. Never copy or reuse one.
    satp521d1_musig_secnonce, 268);
opaque!(/// MuSig2 public nonce.
    satp521d1_musig_pubnonce, 268);
opaque!(/// MuSig2 aggregate nonce.
    satp521d1_musig_aggnonce, 268);
opaque!(/// MuSig2 signing session.
    satp521d1_musig_session, 268);
opaque!(/// MuSig2 partial signature.
    satp521d1_musig_partial_sig, 70);

pub const SATP521D1_FLAGS_TYPE_CONTEXT: c_uint = 1 << 0;
pub const SATP521D1_FLAGS_TYPE_COMPRESSION: c_uint = 1 << 1;
pub const SATP521D1_FLAGS_BIT_COMPRESSION: c_uint = 1 << 8;
pub const SATP521D1_CONTEXT_NONE: c_uint = SATP521D1_FLAGS_TYPE_CONTEXT;
pub const SATP521D1_EC_COMPRESSED: c_uint =
    SATP521D1_FLAGS_TYPE_COMPRESSION | SATP521D1_FLAGS_BIT_COMPRESSION;
pub const SATP521D1_EC_UNCOMPRESSED: c_uint = SATP521D1_FLAGS_TYPE_COMPRESSION;

/// ECDH hash callback: hashes the shared point's coordinates into `output`.
pub type satp521d1_ecdh_hash_function = Option<
    unsafe extern "C" fn(
        output: *mut c_uchar,
        x66: *const c_uchar,
        y66: *const c_uchar,
        data: *mut c_void,
    ) -> c_int,
>;

/// Hardened nonce function for Schnorr signing.
pub type satp521d1_nonce_function_hardened = Option<
    unsafe extern "C" fn(
        nonce66: *mut c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        key66: *const c_uchar,
        pk66: *const c_uchar,
        algo: *const c_uchar,
        algolen: usize,
        data: *mut c_void,
    ) -> c_int,
>;

/// Extra parameters for `satp521d1_schnorrsig_sign_custom`.
#[repr(C)]
pub struct satp521d1_schnorrsig_extraparams {
    pub magic: [c_uchar; 4],
    pub noncefp: satp521d1_nonce_function_hardened,
    pub ndata: *mut c_void,
}

pub const SATP521D1_SCHNORRSIG_EXTRAPARAMS_MAGIC: [c_uchar; 4] = [0x52, 0x1d, 0xda, 0x6f];

unsafe extern "C" {
    pub static satp521d1_context_static: *const satp521d1_context;

    pub fn satp521d1_context_create(flags: c_uint) -> *mut satp521d1_context;
    pub fn satp521d1_context_destroy(ctx: *mut satp521d1_context);
    pub fn satp521d1_context_randomize(
        ctx: *mut satp521d1_context,
        seed32: *const c_uchar,
    ) -> c_int;

    pub fn satp521d1_ec_pubkey_parse(
        ctx: *const satp521d1_context,
        pubkey: *mut satp521d1_pubkey,
        input: *const c_uchar,
        inputlen: usize,
    ) -> c_int;
    pub fn satp521d1_ec_pubkey_serialize(
        ctx: *const satp521d1_context,
        output: *mut c_uchar,
        outputlen: *mut usize,
        pubkey: *const satp521d1_pubkey,
        flags: c_uint,
    ) -> c_int;
    pub fn satp521d1_ec_pubkey_cmp(
        ctx: *const satp521d1_context,
        a: *const satp521d1_pubkey,
        b: *const satp521d1_pubkey,
    ) -> c_int;
    pub fn satp521d1_ec_seckey_verify(
        ctx: *const satp521d1_context,
        seckey: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_ec_pubkey_create(
        ctx: *const satp521d1_context,
        pubkey: *mut satp521d1_pubkey,
        seckey: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_ec_seckey_negate(ctx: *const satp521d1_context, seckey: *mut c_uchar)
    -> c_int;
    pub fn satp521d1_ec_pubkey_negate(
        ctx: *const satp521d1_context,
        pubkey: *mut satp521d1_pubkey,
    ) -> c_int;
    pub fn satp521d1_ec_seckey_tweak_add(
        ctx: *const satp521d1_context,
        seckey: *mut c_uchar,
        tweak66: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_ec_pubkey_tweak_add(
        ctx: *const satp521d1_context,
        pubkey: *mut satp521d1_pubkey,
        tweak66: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_ec_seckey_tweak_mul(
        ctx: *const satp521d1_context,
        seckey: *mut c_uchar,
        tweak66: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_ec_pubkey_tweak_mul(
        ctx: *const satp521d1_context,
        pubkey: *mut satp521d1_pubkey,
        tweak66: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_ec_pubkey_combine(
        ctx: *const satp521d1_context,
        out: *mut satp521d1_pubkey,
        ins: *const *const satp521d1_pubkey,
        n: usize,
    ) -> c_int;

    pub fn satp521d1_keypair_create(
        ctx: *const satp521d1_context,
        keypair: *mut satp521d1_keypair,
        seckey: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_keypair_sec(
        ctx: *const satp521d1_context,
        seckey: *mut c_uchar,
        keypair: *const satp521d1_keypair,
    ) -> c_int;
    pub fn satp521d1_keypair_pub(
        ctx: *const satp521d1_context,
        pubkey: *mut satp521d1_pubkey,
        keypair: *const satp521d1_keypair,
    ) -> c_int;
    pub fn satp521d1_keypair_tweak_add(
        ctx: *const satp521d1_context,
        keypair: *mut satp521d1_keypair,
        tweak66: *const c_uchar,
    ) -> c_int;

    pub fn satp521d1_schnorrsig_sign32(
        ctx: *const satp521d1_context,
        sig132: *mut c_uchar,
        msg32: *const c_uchar,
        keypair: *const satp521d1_keypair,
        aux_rand32: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_schnorrsig_sign_custom(
        ctx: *const satp521d1_context,
        sig132: *mut c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        keypair: *const satp521d1_keypair,
        extraparams: *mut satp521d1_schnorrsig_extraparams,
    ) -> c_int;
    pub fn satp521d1_schnorrsig_verify(
        ctx: *const satp521d1_context,
        sig132: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const satp521d1_pubkey,
    ) -> c_int;

    pub static satp521d1_ecdh_hash_function_sha512: satp521d1_ecdh_hash_function;
    pub fn satp521d1_ecdh(
        ctx: *const satp521d1_context,
        output: *mut c_uchar,
        pubkey: *const satp521d1_pubkey,
        seckey: *const c_uchar,
        hashfp: satp521d1_ecdh_hash_function,
        data: *mut c_void,
    ) -> c_int;

    pub fn satp521d1_musig_pubnonce_parse(
        ctx: *const satp521d1_context,
        nonce: *mut satp521d1_musig_pubnonce,
        in132: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_musig_pubnonce_serialize(
        ctx: *const satp521d1_context,
        out132: *mut c_uchar,
        nonce: *const satp521d1_musig_pubnonce,
    ) -> c_int;
    pub fn satp521d1_musig_aggnonce_parse(
        ctx: *const satp521d1_context,
        nonce: *mut satp521d1_musig_aggnonce,
        in132: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_musig_aggnonce_serialize(
        ctx: *const satp521d1_context,
        out132: *mut c_uchar,
        nonce: *const satp521d1_musig_aggnonce,
    ) -> c_int;
    pub fn satp521d1_musig_partial_sig_parse(
        ctx: *const satp521d1_context,
        sig: *mut satp521d1_musig_partial_sig,
        in66: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_musig_partial_sig_serialize(
        ctx: *const satp521d1_context,
        out66: *mut c_uchar,
        sig: *const satp521d1_musig_partial_sig,
    ) -> c_int;
    pub fn satp521d1_musig_pubkey_agg(
        ctx: *const satp521d1_context,
        agg_pk: *mut satp521d1_pubkey,
        keyagg_cache: *mut satp521d1_musig_keyagg_cache,
        pubkeys: *const *const satp521d1_pubkey,
        n_pubkeys: usize,
    ) -> c_int;
    pub fn satp521d1_musig_pubkey_get(
        ctx: *const satp521d1_context,
        agg_pk: *mut satp521d1_pubkey,
        keyagg_cache: *const satp521d1_musig_keyagg_cache,
    ) -> c_int;
    pub fn satp521d1_musig_pubkey_ec_tweak_add(
        ctx: *const satp521d1_context,
        output_pubkey: *mut satp521d1_pubkey,
        keyagg_cache: *mut satp521d1_musig_keyagg_cache,
        tweak66: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_musig_nonce_gen(
        ctx: *const satp521d1_context,
        secnonce: *mut satp521d1_musig_secnonce,
        pubnonce: *mut satp521d1_musig_pubnonce,
        session_secrand66: *mut c_uchar,
        seckey: *const c_uchar,
        pubkey: *const satp521d1_pubkey,
        msg32: *const c_uchar,
        keyagg_cache: *const satp521d1_musig_keyagg_cache,
        extra_input32: *const c_uchar,
    ) -> c_int;
    pub fn satp521d1_musig_nonce_agg(
        ctx: *const satp521d1_context,
        aggnonce: *mut satp521d1_musig_aggnonce,
        pubnonces: *const *const satp521d1_musig_pubnonce,
        n_pubnonces: usize,
    ) -> c_int;
    pub fn satp521d1_musig_nonce_process(
        ctx: *const satp521d1_context,
        session: *mut satp521d1_musig_session,
        aggnonce: *const satp521d1_musig_aggnonce,
        msg32: *const c_uchar,
        keyagg_cache: *const satp521d1_musig_keyagg_cache,
    ) -> c_int;
    pub fn satp521d1_musig_partial_sign(
        ctx: *const satp521d1_context,
        partial_sig: *mut satp521d1_musig_partial_sig,
        secnonce: *mut satp521d1_musig_secnonce,
        keypair: *const satp521d1_keypair,
        keyagg_cache: *const satp521d1_musig_keyagg_cache,
        session: *const satp521d1_musig_session,
    ) -> c_int;
    pub fn satp521d1_musig_partial_sig_verify(
        ctx: *const satp521d1_context,
        partial_sig: *const satp521d1_musig_partial_sig,
        pubnonce: *const satp521d1_musig_pubnonce,
        pubkey: *const satp521d1_pubkey,
        keyagg_cache: *const satp521d1_musig_keyagg_cache,
        session: *const satp521d1_musig_session,
    ) -> c_int;
    pub fn satp521d1_musig_partial_sig_agg(
        ctx: *const satp521d1_context,
        sig132: *mut c_uchar,
        session: *const satp521d1_musig_session,
        partial_sigs: *const *const satp521d1_musig_partial_sig,
        n_sigs: usize,
    ) -> c_int;
}
