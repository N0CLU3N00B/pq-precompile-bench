// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

//! Prototype C ABI for the WHIR_VERIFY precompile. It calls the WHIR reference implementation
//! (worldfnd/whir) only through the API its README documents: derive a configuration from a
//! fixed parameter set, build the domain separator, receive the commitment, verify one
//! multilinear evaluation claim, and check the deferred linear form.
//!
//! The statement: "the vector committed in `proof` has the multilinear extension value `value`
//! at `point`", with the transcript bound to the 32-byte `session` (the caller puts the hash
//! of its public inputs there, so a proof cannot be replayed for other public inputs).

use std::panic::{catch_unwind, AssertUnwindSafe};

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use whir::{
    algebra::{
        embedding::Basefield,
        fields::Field64_3,
        linear_form::{LinearForm, MultilinearExtension},
    },
    hash,
    transcript::{codecs::Empty, DomainSeparator, Proof, VerifierState},
    DecodingRegime, Mode, Params, ProtocolConfig, RateSchedule,
};

pub type M = Basefield<Field64_3>;

/// Bytes of one extension element in the precompile's input: three 8-byte little-endian
/// coefficients, each below the Goldilocks prime (arkworks' compressed encoding).
pub const EXT_BYTES: usize = 24;
pub const MIN_VARS: u32 = 10;
pub const MAX_VARS: u32 = 24;

/// A fixed parameter set. The precompile names it by one byte; a new set is a new id.
#[derive(Clone, Copy)]
pub struct ParamSet {
    pub bits: u32,
    pub pow: u32,
    pub regime: DecodingRegime,
    pub rate: u32,
    pub fold0: usize,
    pub fold: usize,
}

/// The parameter sets of the prototype. Field: Goldilocks with the cubic extension. Merkle
/// hash: Keccak-256. Schedule: stepping.
pub fn param_set(id: u8) -> Option<ParamSet> {
    match id {
        // 100 bits, Johnson regime, rate 1/2 start, fold 4
        1 => Some(ParamSet { bits: 100, pow: 20, regime: DecodingRegime::Johnson, rate: 1, fold0: 4, fold: 4 }),
        // 100 bits, unique decoding
        2 => Some(ParamSet { bits: 100, pow: 20, regime: DecodingRegime::Unique, rate: 1, fold0: 4, fold: 4 }),
        // 128 bits, Johnson regime
        3 => Some(ParamSet { bits: 128, pow: 20, regime: DecodingRegime::Johnson, rate: 1, fold0: 4, fold: 4 }),
        // 100 bits, Johnson, rate 1/16 start: fewer queries, smaller proof, slower prover
        4 => Some(ParamSet { bits: 100, pow: 20, regime: DecodingRegime::Johnson, rate: 4, fold0: 4, fold: 4 }),
        // proof-size-optimised: rate 1/64 start, 28 bits of proof of work (prover pays, calldata shrinks)
        5 => Some(ParamSet { bits: 100, pow: 28, regime: DecodingRegime::Johnson, rate: 6, fold0: 4, fold: 4 }),
        6 => Some(ParamSet { bits: 128, pow: 28, regime: DecodingRegime::Johnson, rate: 6, fold0: 4, fold: 4 }),
        _ => None,
    }
}

pub fn config(set: ParamSet, num_vars: u32) -> Option<ProtocolConfig<M>> {
    ProtocolConfig::<M>::derive(Params {
        mode: Mode::Standard,
        regime: set.regime,
        bits: set.bits,
        pow: set.pow,
        hash: hash::KECCAK,
        size: 1usize << num_vars,
        rate: set.rate,
        folds: [set.fold0, set.fold],
        schedule: RateSchedule::Stepping,
    })
    .ok()
}

pub fn session_label(session: &[u8; 32]) -> String {
    format!("shibarium-whir-verify-v1:{}", hex::encode(session))
}

pub fn decode_ext(bytes: &[u8]) -> Option<Field64_3> {
    if bytes.len() != EXT_BYTES {
        return None;
    }
    let mut slice = bytes;
    let x = Field64_3::deserialize_compressed(&mut slice).ok()?;
    // canonical: re-encoding gives the same bytes (rejects values >= p in any coefficient)
    let mut back = Vec::with_capacity(EXT_BYTES);
    x.serialize_compressed(&mut back).ok()?;
    if back != bytes {
        return None;
    }
    Some(x)
}

pub fn encode_ext(x: &Field64_3) -> Vec<u8> {
    let mut out = Vec::with_capacity(EXT_BYTES);
    x.serialize_compressed(&mut out).expect("serialize");
    out
}

/// Proof bytes on the wire: `len(narg_string)` as 4 bytes big-endian, `narg_string`, `hints`.
/// (In a debug build the library's `Proof` also carries the list of transcript interactions;
/// a release build has only these two fields.)
pub fn encode_proof(p: &Proof) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + p.narg_string.len() + p.hints.len());
    out.extend_from_slice(&(p.narg_string.len() as u32).to_be_bytes());
    out.extend_from_slice(&p.narg_string);
    out.extend_from_slice(&p.hints);
    out
}

pub fn decode_proof(bytes: &[u8]) -> Option<Proof> {
    if bytes.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes(bytes[0..4].try_into().ok()?) as usize;
    if bytes.len() - 4 < n {
        return None;
    }
    Some(Proof { narg_string: bytes[4..4 + n].to_vec(), hints: bytes[4 + n..].to_vec() })
}

/// Result codes of `whir_ffi_verify`.
pub const OK_VALID: i32 = 1;
pub const OK_INVALID: i32 = 0;
pub const ERR_MALFORMED: i32 = -1;
pub const ERR_PANIC: i32 = -2;

/// Verify. The arguments are the parsed fields of the precompile input; the Go side has
/// checked lengths. Returns 1 (valid), 0 (invalid proof), -1 (malformed: unknown set, bad
/// variable count, non-canonical element), -2 (the library panicked; treated as invalid).
pub fn verify(set_id: u8, num_vars: u32, session: &[u8; 32], point: &[u8], value: &[u8], proof: &[u8]) -> i32 {
    let Some(set) = param_set(set_id) else { return ERR_MALFORMED };
    if !(MIN_VARS..=MAX_VARS).contains(&num_vars) || point.len() != num_vars as usize * EXT_BYTES {
        return ERR_MALFORMED;
    }
    let mut coords = Vec::with_capacity(num_vars as usize);
    for c in point.chunks(EXT_BYTES) {
        match decode_ext(c) {
            Some(x) => coords.push(x),
            None => return ERR_MALFORMED,
        }
    }
    let Some(value) = decode_ext(value) else { return ERR_MALFORMED };
    let Some(config) = config(set, num_vars) else { return ERR_MALFORMED };

    let form = MultilinearExtension::<Field64_3> { point: coords };
    let forms: [&dyn LinearForm<Field64_3>; 1] = [&form];
    let label = session_label(session);
    let ds = DomainSeparator::protocol(&config).session(&label).instance(&Empty);

    let Some(proof) = decode_proof(proof) else { return OK_INVALID };
    let mut vs = VerifierState::new_std(&ds, &proof);
    let Ok(commitment) = config.receive_commitment(&mut vs) else { return OK_INVALID };
    let Ok(final_claim) = config.verify(&mut vs, commitment, &forms, &[value]) else { return OK_INVALID };
    if final_claim.verify(&forms).is_err() {
        return OK_INVALID;
    }
    OK_VALID
}

/// C entry point. Pointers may be null only when the matching length is 0.
#[no_mangle]
pub unsafe extern "C" fn whir_ffi_verify(
    set_id: u8,
    num_vars: u32,
    session: *const u8,
    point: *const u8,
    point_len: usize,
    value: *const u8,
    value_len: usize,
    proof: *const u8,
    proof_len: usize,
) -> i32 {
    let slice = |p: *const u8, n: usize| -> &[u8] {
        if n == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(p, n)
        }
    };
    let mut s = [0u8; 32];
    s.copy_from_slice(slice(session, 32));
    let (pt, v, pr) = (slice(point, point_len), slice(value, value_len), slice(proof, proof_len));
    match catch_unwind(AssertUnwindSafe(|| verify(set_id, num_vars, &s, pt, v, pr))) {
        Ok(code) => code,
        Err(_) => ERR_PANIC,
    }
}
