extern "C" {
/** @file
  Pseudorandom Number Generator Wrapper Implementation over OpenSSL.

Copyright (c) 2012 - 2018, Intel Corporation. All rights reserved.<BR>
SPDX-License-Identifier: BSD-2-Clause-Patent

**/
// The loader seeds with EDK2's checked CPU RNG, not a timestamp string.
#include <Uefi.h>
#include <CrtLibSupport.h>
#include <Library/RngLib.h>
#include <openssl/rand.h>
BOOLEAN EFIAPI RandomSeed (CONST UINT8 *Seed, UINTN SeedSize) {
  UINT64 Entropy[4];
  if (SeedSize > INT_MAX) { return FALSE; }
  if (Seed == NULL) {
    for (UINTN Index = 0; Index < 4; ++Index) {
      if (!GetRandomNumber64 (&Entropy[Index])) { ZeroMem (Entropy, sizeof (Entropy)); return FALSE; }
    }
    RAND_seed (Entropy, sizeof (Entropy));
    ZeroMem (Entropy, sizeof (Entropy));
  } else { RAND_seed (Seed, (int)SeedSize); }
  return RAND_status () == 1;
}

} // extern "C"
