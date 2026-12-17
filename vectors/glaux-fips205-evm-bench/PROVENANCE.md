<!--
SPDX-FileCopyrightText: 2026 Alex (Stoney)
SPDX-License-Identifier: Apache-2.0
-->

# Vectors from glaux-eth/fips205-evm-bench

- Upstream: https://github.com/glaux-eth/fips205-evm-bench
- Commit: `c114449648b3259b4d2742e9507bce54e4cf89d0` (2026-12-17T19:11:45Z); the
  three files below were last changed in `063fc5d2f076c235aee2cda9a4e82915bf6fcd78`
  (pull request #11, "add paired worst-case SLH-DSA-SHA2-128s vectors").
- Copied verbatim:

  | File here | Upstream path | SHA-256 |
  |---|---|---|
  | `pure-empty.jsonl` | `corpus/pure-empty.jsonl` | `2d239bc76115fa606f57bc89547d34f045cb03b89178bd6e4b1451758b1e32bd` (also in upstream `corpus/SHA256SUMS`) |
  | `LICENSE` | `LICENSE` | `d0d211e1fb7d9926f5e1693cab1e843b42152cdc39d38638a5cf83b3530feaaa` |
  | `NOTICE` | `NOTICE` | `8914b8798f0506fc10f1d32bd2b053055b99c6e037d3d124a417b3a04018c0b2` |

- Licence: MIT (`LICENSE`; `NOTICE` names the sources inside the corpus). The
  `andreolf-*` rows come from andreolf/mldsa-gas-bench at commit
  `4328ebd719831016b83fc9b93e60bf671aeece7d` (Copyright (c) 2026 Francesco
  Andreoli, MIT); the corpus's NIST ACVP rows are public domain in the US.

Used here: the ten rows `andreolf-valid-0` to `-4` and `andreolf-worst-0` to `-4`
(SLH-DSA-SHA2-128s, 32-byte message, empty context; each valid/worst pair shares
public key and message). `gobench/cmd/vecimport` writes them to
`vectors/andreolf-sha2-128s.txt` (kinds `andreolf-valid`, ids `av0`-`av4`;
`andreolf-worst`, ids `aw0`-`aw4`) after checking that circl and this project's
counting verifier both accept the valid and reject the worst rows. The hash-call
counts it records for the five worst rows (3,105, 3,090, 3,090, 3,075, 3,090)
equal the `hash_calls` values in andreolf's `slhdsa_sha2_128s_32_worst.rsp`, and
all ten rows equal that file's and `slhdsa_sha2_128s_32.rsp`'s first five
entries (signature = `sm` without its 32-byte message suffix); both checked once
against the upstream files at the commits above. The worst rows were ground with
2^24 candidates per layer (andreolf's file header), this project's own `ground`
vectors with 2^30 (README, "Grinding").

Other rows of `pure-empty.jsonl` are not used.
