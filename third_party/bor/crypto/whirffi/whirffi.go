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

//go:build whirffi

// Package whirffi calls the WHIR reference verifier through a small Rust static library
// (crypto/whirffi/rust). PROTOTYPE ONLY: build the library first with
// `cargo build --release --locked` in crypto/whirffi/rust, then build bor with `-tags whirffi`.
package whirffi

/*
#cgo LDFLAGS: -L${SRCDIR}/rust/target/release -lwhir_ffi -lm -ldl -lpthread
#include <stdint.h>
#include <stddef.h>
int32_t whir_ffi_verify(uint8_t set_id, uint32_t num_vars, const uint8_t* session,
	const uint8_t* point, size_t point_len, const uint8_t* value, size_t value_len,
	const uint8_t* proof, size_t proof_len);
*/
import "C"

import "unsafe"

// Available reports whether the library is linked in.
const Available = true

func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// Verify returns 1 (valid), 0 (invalid), -1 (malformed) or -2 (library panic).
func Verify(setID uint8, numVars uint32, session, point, value, proof []byte) int {
	r := C.whir_ffi_verify(C.uint8_t(setID), C.uint32_t(numVars), ptr(session),
		ptr(point), C.size_t(len(point)), ptr(value), C.size_t(len(value)),
		ptr(proof), C.size_t(len(proof)))
	return int(r)
}
