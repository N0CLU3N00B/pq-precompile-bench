// SPDX-FileCopyrightText: 2026 Alex (Stoney)
// SPDX-License-Identifier: Apache-2.0
//
// Checks that an emulator really refuses the instructions the binary check
// looks for. "isa-probe sha" executes sha256rnds2, "isa-probe avx512" a
// 512-bit vpaddd; "isa-probe none" executes neither. Exit status: 0 the
// instruction ran, 3 it raised SIGILL (caught here, so no core dump).
// Build: gcc -O1 -static -o isa-probe scripts/isa-probe.c
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void on_sigill(int sig) {
  (void)sig;
  static const char msg[] = "SIGILL\n";
  if (write(1, msg, sizeof msg - 1) < 0) {
    _exit(4);
  }
  _exit(3);
}

int main(int argc, char **argv) {
  signal(SIGILL, on_sigill);
  if (argc < 2 || strcmp(argv[1], "none") == 0) {
    puts("none: ok");
    return 0;
  }
  if (strcmp(argv[1], "sha") == 0) {
    __asm__ volatile("pxor %%xmm0, %%xmm0\n\tsha256rnds2 %%xmm0, %%xmm1, %%xmm2" ::: "xmm0", "xmm1", "xmm2");
    puts("sha: executed");
    return 0;
  }
  if (strcmp(argv[1], "avx512") == 0) {
    __asm__ volatile("vpaddd %%zmm1, %%zmm2, %%zmm3" ::: "xmm1", "xmm2", "xmm3");
    puts("avx512: executed");
    return 0;
  }
  return 2;
}
