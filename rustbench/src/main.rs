// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0

//! Times RustCrypto `slh-dsa` 0.2.0 verification (pure mode, empty context)
//! on the SLH-DSA vectors of the slhdsa-bench-pack vector files. Each timed
//! call parses the public key and the signature and verifies, as a
//! precompile would. Output lines match `pqbench`:
//!
//!   I <key> <value...>
//!   C <impl> <set> <kind> <id> ok|FAIL
//!   S <pass> <impl> <set> <kind> <id> <calls> <ns>

use std::io::{BufRead, BufWriter, Write};
use std::time::Instant;

use slh_dsa::{ParameterSet, Sha2_128s, Shake128s, Signature, VerifyingKey};

struct Vector {
    set: String,
    kind: String,
    id: String,
    calls: String,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    assert!(b.len() % 2 == 0, "odd hex length");
    let v = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex digit"),
    };
    b.chunks(2).map(|p| v(p[0]) << 4 | v(p[1])).collect()
}

fn verify<P: ParameterSet>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<P>::try_from(pk) else { return false };
    let Ok(sig) = Signature::<P>::try_from(sig) else { return false };
    vk.try_verify_with_context(msg, &[], &sig).is_ok()
}

fn main() {
    let mut vectors_path = String::from("vectors/pq-vectors.txt");
    let mut samples: usize = 300;
    let mut pass: usize = 1;
    let mut impl_name = String::from("rustcrypto-slh-dsa-0.2.0");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().expect("missing value");
        match a.as_str() {
            "-vectors" => vectors_path = val(),
            "-samples" => samples = val().parse().expect("samples"),
            "-pass" => pass = val().parse().expect("pass"),
            "-impl" => impl_name = val(),
            _ => panic!("unknown argument {a}"),
        }
    }

    // -vectors takes a comma-separated list of files.
    let mut vecs = Vec::new();
    let lines = vectors_path.split(',').flat_map(|p| {
        let file = std::fs::File::open(p).unwrap_or_else(|e| panic!("open vector file {p}: {e}"));
        std::io::BufReader::new(file).lines()
    });
    for line in lines {
        let line = line.expect("read vector file");
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 10 || f[0] != "V" || !f[1].starts_with("slh-") {
            continue;
        }
        vecs.push(Vector {
            set: f[1].into(),
            kind: f[2].into(),
            id: f[3].into(),
            calls: f[4].into(),
            pk: unhex(f[7]),
            msg: unhex(f[8]),
            sig: unhex(f[9]),
        });
    }

    let out = std::io::stdout();
    let mut w = BufWriter::with_capacity(1 << 20, out.lock());
    let soft = cfg!(sha2_backend = "soft");
    writeln!(w, "I slhbench impl={impl_name} sha2_backend_soft={soft}").unwrap();

    for set in ["slh-sha2-128s", "slh-shake-128s"] {
        let run: fn(&[u8], &[u8], &[u8]) -> bool = if set == "slh-sha2-128s" {
            verify::<Sha2_128s>
        } else {
            verify::<Shake128s>
        };
        let vs: Vec<&Vector> = vecs.iter().filter(|v| v.set == set).collect();
        assert!(!vs.is_empty(), "no vectors for {set}");
        for v in &vs {
            // Valid kinds: this project's honest vectors and andreolf-valid; all others must fail.
            let valid = v.kind == "honest" || v.kind == "andreolf-valid";
            let ok = run(&v.pk, &v.msg, &v.sig) == valid;
            writeln!(w, "C {impl_name} {set} {} {} {}", v.kind, v.id, if ok { "ok" } else { "FAIL" }).unwrap();
            if !ok {
                w.flush().unwrap();
                eprintln!("slhbench: {set} {} gave the wrong result", v.id);
                std::process::exit(1);
            }
        }
        for _ in 0..samples {
            for v in &vs {
                let t0 = Instant::now();
                std::hint::black_box(run(
                    std::hint::black_box(&v.pk),
                    std::hint::black_box(&v.msg),
                    std::hint::black_box(&v.sig),
                ));
                let ns = t0.elapsed().as_nanos();
                writeln!(w, "S {pass} {impl_name} {set} {} {} {} {ns}", v.kind, v.id, v.calls).unwrap();
            }
        }
    }
}
