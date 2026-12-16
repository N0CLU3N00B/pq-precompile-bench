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

//! Test-vector generator: proves with the WHIR reference implementation's documented prover API
//! and writes one JSON object per line: the precompile input, the expected result, the proof size,
//! the prover time and the native verifier time (median of `reps` runs through `verify`).
//! Usage: whir-ffi-gen <set id> <num vars> <seed> <reps>

use std::time::Instant;

use ark_ff::Field;
use whir::{
    algebra::{
        fields::{Field64, Field64_3},
        linear_form::{Evaluate, LinearForm, MultilinearExtension},
    },
    buffer::Buffer,
    transcript::{codecs::Empty, DomainSeparator, ProverState},
};
use whir_ffi::{config, encode_ext, encode_proof, param_set, session_label, verify, M};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn base(&mut self) -> Field64 {
        Field64::from(self.next() >> 1)
    }
    fn ext(&mut self) -> Field64_3 {
        let elems = [self.base(), self.base(), self.base()];
        Field64_3::from_base_prime_field_elems(elems).expect("degree 3")
    }
}

fn input(set: u8, vars: u32, session: &[u8; 32], point: &[Field64_3], value: &Field64_3, proof: &[u8]) -> Vec<u8> {
    let mut v = vec![1u8, set, vars as u8];
    v.extend_from_slice(session);
    for p in point {
        v.extend(encode_ext(p));
    }
    v.extend(encode_ext(value));
    v.extend_from_slice(proof);
    v
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let set_id: u8 = args[1].parse().unwrap();
    let vars: u32 = args[2].parse().unwrap();
    let seed: u64 = args[3].parse().unwrap();
    let reps: usize = args[4].parse().unwrap();
    let set = param_set(set_id).expect("set");
    let cfg = config(set, vars).expect("config");
    let mut rng = Rng(seed);

    let mut session = [0u8; 32];
    for chunk in session.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next().to_le_bytes());
    }
    let witness: Vec<Field64> = (0..1u64 << vars).map(|_| rng.base()).collect();
    let point: Vec<Field64_3> = (0..vars).map(|_| rng.ext()).collect();
    let form = MultilinearExtension::<Field64_3> { point: point.clone() };
    let value = form.evaluate(&M::default(), &witness);
    let forms: [&dyn LinearForm<Field64_3>; 1] = [&form];
    let label = session_label(&session);
    let ds = DomainSeparator::protocol(&cfg).session(&label).instance(&Empty);

    let t0 = Instant::now();
    let mut ps = ProverState::new_std(&ds);
    let committed = cfg.commit(&mut ps, Buffer::from(witness));
    cfg.prove(&mut ps, committed, &forms, &[value]);
    let proof = ps.proof();
    let prove_ms = t0.elapsed().as_secs_f64() * 1e3;
    eprintln!(
        "narg_string {} bytes, hints {} bytes",
        proof.narg_string.len(),
        proof.hints.len()
    );
    let proof: Vec<u8> = encode_proof(&proof);
    let zeros = proof.iter().filter(|b| **b == 0).count();
    eprintln!("wire proof {} bytes, {} zero bytes, calldata gas {}", proof.len(), zeros, 16 * (proof.len() - zeros) + 4 * zeros);

    let mut times = Vec::with_capacity(reps);
    for _ in 0..reps {
        let t = Instant::now();
        let r = verify(set_id, vars, &session, &point.iter().flat_map(encode_ext).collect::<Vec<_>>(), &encode_ext(&value), &proof);
        times.push(t.elapsed().as_secs_f64() * 1e6);
        assert_eq!(r, 1, "honest proof must verify");
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median_us = times[times.len() / 2];

    let emit = |name: &str, inp: &[u8], expected: i32| {
        let name = if name.starts_with("set") { name.to_string() } else { format!("set{set_id}-vars{vars}-seed{seed}-{name}") };
        println!(
            "{{\"name\":\"{}\",\"set\":{},\"vars\":{},\"proofBytes\":{},\"proveMs\":{:.1},\"verifyUsMedian\":{:.1},\"expected\":{},\"input\":\"{}\"}}",
            name, set_id, vars, proof.len(), prove_ms, median_us, expected, hex::encode(inp)
        );
    };
    let good = input(set_id, vars, &session, &point, &value, &proof);
    emit(&format!("set{set_id}-vars{vars}-seed{seed}-valid"), &good, 1);

    // invalid: wrong value, wrong session, flipped proof byte (middle and last), truncated proof
    let wrong_value = value + Field64_3::ONE;
    emit("wrong-value", &input(set_id, vars, &session, &point, &wrong_value, &proof), 0);
    let mut s2 = session;
    s2[0] ^= 1;
    emit("wrong-session", &input(set_id, vars, &s2, &point, &value, &proof), 0);
    for pos in [0usize, proof.len() / 2, proof.len() - 1] {
        let mut p2 = proof.clone();
        p2[pos] ^= 0x01;
        emit(&format!("flip-proof-byte-{pos}"), &input(set_id, vars, &session, &point, &value, &p2), 0);
    }
    emit("truncated-proof", &input(set_id, vars, &session, &point, &value, &proof[..proof.len() - 1]), 0);
    emit("empty-proof", &input(set_id, vars, &session, &point, &value, &[]), 0);
}
