# Host-side unit tests

Debug-only host tests for the pure logic of the KernelForge lab trio. They run
entirely on the dev host - no VM, no kernel, no provider services. The test
targets are compiled as Debug (`-O0 -DDEBUG` / `/Od /DDEBUG`); the runner
refuses any non-Debug build type.

## Run

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run-unit-tests.ps1
```

Three small executables are built into `out\tests\host\` and run in sequence:

| Executable | Toolchain | Why that toolchain |
|---|---|---|
| `kf_driver_tests.exe` | msys64 `clang64` | the driver unity's fragments use GNU-style inline asm (`intrin.hpp`) |
| `f1_job_tests.exe` | msys64 `clang64` | the job ABI/validators/crypto headers are freestanding C++ (no Win32) |
| `kf_mapload_tests.exe` | MSVC (`cl.exe` via vcvars64) | mapload's CRT surface (`_strtoui64`, `sprintf_s`) and the mapload product itself are MSVC |

Exit code 0 with three `0 failed` summaries means green.

## What is covered

### `driver_tests.cpp` - Engine-ci/Driver freestanding fragments

Replicates `main.cpp`'s unity order (`Lib/structs.h` -> `Lib/utils.h` ->
`Crypt.cpp` -> `Scan.cpp`) and includes the fragments directly, so the tested
code is the product source, not a copy.

| Product | Tests pin |
|---|---|
| `Crypt.cpp` - `XorSeed`, `Encode`, `Decode`, `EncodeName`, `EncodeBytes` | XOR involution; exactly N-1 elements transformed; per-name encode contract for the debug/test name `PsLoadedModuleList`: no NUL inside, every byte >= 0x80 (defeats plain-ASCII scans), exact `byte ^ SEED` decode symmetry, terminator preserved, name fits the 40-byte storage |
| `Scan.cpp` - `HexToByte` | digit/uppercase/lowercase mapping; invalid input returns `0xFF` (documented) |
| `Scan.cpp` - `PatternToBytes` | hex pairs, single `?` wildcard token, space handling, empty signature, mixed-case nibbles, the `"0?"` low-nibble quirk, `Pattern<N>` Encode/Decode round trip |
| `Scan.cpp` - `SignatureScan` | leftmost-match semantics, `?` sentinel coverage, all-wildcard first-position, first-byte reject path, no-match, range-shorter-than-signature guard, exact-size range, reversed range, null end/signature, empty signature |
| `Scan.cpp` - `FindFuncExports` / `FindFuncExportsBatch` | export-table walk on a mapped-layout mini PE: name -> RVA resolution for two names, missing name -> null slot, no export directory -> null, batch fill/order |
| `Scan.cpp` - `SectionScan`; `Locate.cpp` - `ScanModuleImage` | .text-first then PAGE fallback on a mapped-layout mini PE, missing section, null base |
| `Strings.h` - encoded names + pattern table | decoded names equal the plaintext (`PAGE`, `.text`); pinned pattern lengths (PteBase 13, PfnPteAddress 18); every pattern nonzero/<=64 and free of a literal `0x3F` (the wildcard sentinel) |
| `Lib/pure.h` - `WideEqualsIgnoreCase` | case-folded match (`Ci.dll` vs `ci.DLL`), B must end exactly at Count, A must not end early, empty strings |
| `Lib/pure.h` - `IsObjectKernelPointer` | `0xFFFF800000000000` floor accepted, `0xFFFF7FFF...`/user VA/0 rejected |
| `Scan.cpp` - string helpers | `StringLength`, `StringEquals` (case-sensitive + prefix cases), `BytesEqual` (null/0), `WideStringLength`, `WideStringEquals` (byte compare + prefix cases) |

**Documented quirks pinned by the tests:**
- `XorSeed` never transforms the *last* array element (trailing-NUL convention).
  `EncodeBytes(std::array<char,N>)` therefore loses a non-zero last byte.
  Runtime callers pass `Pattern<N>`, whose last byte is the terminator.
- `PatternToBytes("4A ?? 60")` is one `?` sentinel + a hex pair (len 3), not two
  wildcards: after a `?` the parser advances two characters and consumes the
  second `?`.
- `SignatureScan` takes the **decoded** signature bytes (`PatternToBytes`
  output), not the textual pattern string.
- A literal `0x3F` byte in a decoded signature is treated as a wildcard,
  because `'?'` (0x3F) is the wildcard sentinel. No current `Strings.h`
  signature contains 0x3F; the test pins the behavior for future pattern
  authors.

### `mapload_tests.cpp` - mapload mapper + controller fragments

`mapper/map.cpp` and `controller/config.cpp` are included as fragments (their
logic is `static`/anonymous) with the control layer and the KernelForge
foreign-memory API stubbed. The `Log()` stub forwards to stdout with a
`[stub-Log]` tag, so the product's own reject-branch messages appear in the
test output.

| Product | Tests pin |
|---|---|
| `mapper/map.cpp` - `RangeInImage` | in-range/out-of-range/overflow guard; the documented `offset == imageSize && length == 0` in-bounds edge |
| `mapper/map.cpp` - `ApplyRelocs` | DIR64 patching by delta, ABSOLUTE skip, HIGHLOW (type 3) applies the low-32 delta and rejects an out-of-image target, `RelocProbe` first-patch capture (and non-overwrite when pre-filled), empty-directory no-op, reject paths: size-without-RVA, directory range outside image, malformed block size, zero block, DIR64 target outside image, unsupported relocation type |
| `mapper/map.cpp` - `ResolveImports` | ntoskrnl-only by-name resolution end to end with **exact IAT address and resolved-name assertions**, ILT unchanged, terminator zero; rejects: directory smaller than a descriptor, module-name RVA outside the image, ordinal import, by-name RVA outside, `FirstThunk == 0`, descriptor table outside, 256 descriptors without a terminator, empty/non-ntoskrnl module; `NTOSKRNL.EXE` accepted (case-insensitive); `{0, nonzero}` resolves trivially (documented asymmetry with `ApplyRelocs`) |
| `mapper/map.cpp` - `StripImportMetadata` | import directory cleared, descriptor zeroed, module-name string wiped, **IAT survives**, ILT and hint/name entry zeroed; `OriginalFirstThunk == 0` leaves the hint/name string resident (documented limitation - the product only walks the OFT) |
| `mapper/map.cpp` - `MapImage` (end to end) | full publish path against a fake kernel heap (kernel-range addresses translating to host buffers): PE validation rejects, section copy, page-aligned and unaligned base modes, global-PTE allocation, relocation patch + provider readback verification, IAT patch, headerless publish, `.reloc`/`.pdata` zeroing (and `.pdata` preservation when `StripPdata=false`) |
| `controller/config.cpp` - `Parser`/`LoadConfig` | full JSON object, defaults, unknown keys skipped, bool/negative/fraction rejects, providers list/empty list, string escapes (`\u0042`, `\n`, `\/`, `\\`, non-ASCII -> `?`, unknown escape), malformed inputs, documented quirks (trailing text after `}` accepted, leading-zero octal), `LoadConfig` success with `cfg.path`, BOM, empty/truncated files, missing file |
| `controller/pure.h` - bootstrap helpers | `IsAbsolutePath`/`JoinPath` (incl. documented Windows-semantics quirks), `ParseU64Arg` (hex/decimal/garbage/overflow quirk), `PostboxHashBytes`/`PostboxMarkerPresent` (pinned custom-FNV values, reason strings), `ResolveDriverPath` precedence (`--sys` > config driver > canonical job-only build), `FillPostboxImageLayout` (header + section map, Rx/RwNx/RNx flags, PE32+/size rejects), `FindWorkspaceRootFromExe` (out\build walk, fallback, skip-without-build) |
| `controller/pure.h` - section teardown | `ZeroSectionByName` zeroes `.reloc`/`.pdata`, VirtualSize 0 -> RawSize, absent/out-of-range -> no-op, crossing the end clamps |
| `config.cpp` - default search order | `LoadConfig("")` workspace `mapload.json` wins, malformed workspace file is a hard failure (no exe-dir fallback), no file -> defaults, exe-dir fallback when the workspace has none |

### `f1_job_tests.cpp` - job batch ABI, validators, crypto

| Product | Tests pin |
|---|---|
| `PostboxJobConfig` / `PostboxJobBatch` | struct sizes and field offsets, derived key schedule layout, magic/version values, `PostboxJobMax`/`PostboxJobMaxBytes`/`PostboxJobSectionMax` |
| `PostboxJobConfigValid` / `PostboxJobBatchValid` | every reject branch (magic/version/reserved, pid/create-time pair, buffer VA/size bounds, count, layout, job op/size/range/data offset) and the exact accept edges, including nonzero derived ChaCha/SipHash key checks; validation is pure |
| `PostboxJobCrypto.h` | SipHash key/body sensitivity; `JobBatchMac` stability and tamper detection; `JobCryptBatch`/`JobCryptData` round trips, request/result domain separation, chunked-keystream continuity; end-to-end seal/authenticate/open/validate flow |

### Kernel DEBUG self-tests (`#ifdef DEBUG` in `Engine-ci/Driver`)

The kernel-only paths cannot run on the host, so they are covered by DEBUG-only
self-tests following the existing `VerifyPteBase`/`VerifyMemory` pattern. Release
builds compile both the calls and the functions out.

| Self-test | Call site | What it pins |
|---|---|---|
| `VerifyPteBase` / `VerifyMemory` (`Mem.cpp`) | DriverEntry steps 0.5-0.6 | PTE base and PA/VA translation cross-checks against `MmGetPhysicalAddress` / `MmGetVirtualForPhysical`; read/write path round trips |
| `VerifyMemSetPreStartNtoskrnl` (`Mem.cpp`) | DriverEntry step 0.7 | `CachedNtoskrnl` equals the loader-supplied base; the SEED-XOR name decode recovers `PsLoadedModuleList`; decoded buffers are wiped |
| `VerifyProcessEnumeration` (`Process.cpp`) | DriverEntry step 0.8 | `EnumerateEProcess(L"System", 4) == PsInitialSystemProcess`; `EnumerateKProcess(L"ntoskrnl.exe") == GetNtoskrnl()`; a missing process returns null; the System PEB walk returns null |
| `VerifyFindFuncExports` (`Scan.cpp`) | DriverEntry step 0.9 | the real ntoskrnl export walk returns the same addresses as the `__imp_PsInitialSystemProcess`/`__imp_PsLoadedModuleList` slots; a missing name returns null; the batch fills the same results |

The DEBUG variant is built with `-DDEBUG_BUILD=ON` (Ninja + clang64,
`CMAKE_BUILD_TYPE=Debug`); the release build is unchanged. These checks run only
inside the mapped driver and are not part of `run-unit-tests.ps1`.

## Product bugs / findings surfaced by the tests and the review

| Finding | Status |
|---|---|
| `mapload/controller/config.cpp`: `Parser` stored its input as `const std::string&`, so `Parser p("literal")` dangled | **Fixed** (stores `std::string` by value) |
| `StripImportMetadata` with `OriginalFirstThunk == 0` leaves the hint/name entry resident (only the OFT is walked; `ResolveImports` already overwrote the FirstThunk by-name RVAs) | Documented + pinned by test; the normal PE shape has a separate OFT |
| `ApplyRelocs` accepts `{VirtualAddress=0, Size=0}` but rejects `{0, nonzero}`; `ResolveImports` accepts `{0, nonzero}` as "none declared" | Documented asymmetry, pinned by tests |
| `mapload/main.cpp` `IsAbsolutePath`: `C:foo` returns true (drive-relative) and `\foo` false (single-rooted paths are absolute on Windows) | Reported, not fixed (pinned by test as documented semantics) |
| `SignatureScan` treats a literal `0x3F` as a `?` wildcard sentinel | Documented + pinned by test; no current signature is affected |

## Deferred coverage (explicit next steps)

| Area | Why deferred | Suggested approach |
|---|---|---|
| Provider/SCM bring-up, global-PTE mapping, APC delivery, and real cross-process job copies | these need a live kernel and the signed provider drivers; the host tests cover only pure validation, layout, and crypto | lab VM + KDNET; run `--job-self` first, then `--job-pid ...` with a disposable target |

## Adding a test

- Driver-side pure code: extend `driver_tests.cpp`; keep the unity include order.
- Job batch ABI/validators/crypto: extend `f1_job_tests.cpp`.
- Mapload-side pure code: extend `mapload_tests.cpp`; stub new externs in the
  stub block (control layer + KernelForge symbols) and keep `Log()` forwarded.
- Use the `CHECK(...)` micro-harness; one behaviour per check; when pinning a
  quirk, state the product source line in the comment.
- Re-run the script; a red test must name the product function and the input.
