#pragma once

// Runtime strings/signatures used by the job-only driver. They are stored
// encoded so the plain text does not appear in Driver.sys.
//
// Include this after Crypt.cpp and Scan.cpp, which provide Encode/Decode and
// PatternToBytes. Debug messages are not listed here: print() compiles to
// nothing in release builds.

// PE section names used by Locate.cpp.
constexpr auto PageSectionName = Encode("PAGE");
constexpr auto TextSectionName = Encode(".text");

// 'mov rdx, imm64; shl rdx, 19h' inside MmGetVirtualForPhysical, where the
// imm64 IS PTE_BASE (GetPteBase reads it at match + 2). The bytes at match +
// 10..13 are the shl opcode and its displacement byte 0x19.
constexpr auto PteBaseSignature = EncodeBytes(PatternToBytes("48 BA ? ? ? ? ? ? ? ? 48 C1 E2"));

// 'mov rax, imm64; mov rax, [rax+rdx*8]; shl rax, 19h' inside
// MmGetVirtualForPhysical. The imm64 is the PfnDatabase PteAddress column
// (GetPfnPteAddressBase reads it at match + 2); the shl displacement sits at
// match + 17.
constexpr auto PfnPteAddressSignature = EncodeBytes(PatternToBytes(
    "48 B8 ? ? ? ? ? ? ? ? 48 8B 04 D0 48 C1 E0 19"));

// Fail the build if a runtime signature contains an invalid hex token.
static_assert(PatternIsValid(PteBaseSignature) &&
              PatternIsValid(PfnPteAddressSignature),
              "invalid hex token in a runtime signature");
