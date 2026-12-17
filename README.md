# Engine-ci job-only driver

Engine-ci is the kernel driver side of the job-only loader. Its product is a
one-shot, manually mapped Windows x64 kernel driver (`Driver.sys`) built from a
single unity translation unit. It refuses a normal SCM load and expects the
loader-supplied `PostboxJobConfig` in argument 2 plus a SEC_IMAGE system-space
view of the image.

## Layout

- `Driver/main.cpp` - unity root and `DriverEntry`; includes `Driver/Lib`,
  `Crypt.cpp`, `Scan.cpp`, `MemCache.h`, `Mem.cpp`, `Process.cpp`,
  `PostboxJobShared.cpp`, the `Common/` crypto headers, and `PostboxJob.cpp`.
- `Common/Postbox.h` - config, batch, and result ABI plus pure validators.
  `PostboxJobApi` v2 (at config page `+0x200`, size `0x28`) carries the
  loader-resolved kernel API pointers: `PsLookupProcessByProcessId`,
  `ObfDereferenceObject`, `MmCopyVirtualMemory`, and `PsGetCurrentProcess`.
- `Common/PostboxCrypto.h`, `Common/PostboxJobCrypto.h` - ChaCha20,
  SipHash-2-4, KDF, and sealed batch/data helpers.
- `Driver/vendor/` - CrossWDK headers and build support.
- `tests/host/` - host-side tests for the pure driver, ABI, and crypto helpers.

## Runtime behavior

- The PE entry point is linked directly to `DriverEntry`; there is no CrossWDK
  `_start` constructor-walk stub and no dynamic initializer. The image imports
  no kernel exports: external kernel calls come from the loader-supplied API
  table.
- `DriverEntry` refuses a normal load when `DriverObject` and `DriverSection`
  indicate SCM loading, validates `PostboxJobConfig`, and verifies the image
  section layouts (`.text` RX, writable sections RW/NX, retained read-only
  sections R/NX).
- The driver copies the config and API table from the nonpaged pool config
  page to the kernel stack and wipes the config/API page regions before doing
  work. Stack copies of config, keys, API table, batch, and data chunks are
  wiped on every return path.
- The current process comes from the loader-resolved `PsGetCurrentProcess`
  thunk; there is no driver-side MSR or KPCR/KTHREAD current-process walk.
- Cross-process targets are resolved through the loader-supplied
  `PsLookupProcessByProcessId`, checked against `CreateTime`, and released with
  `ObfDereferenceObject` on every exit path. Data moves through
  `MmCopyVirtualMemory` in KernelMode using a fixed 0x400-byte stack chunk.
- The sealed batch and per-job data regions are ChaCha20-encrypted and
  SipHash-2-4-authenticated; result data and result records are authenticated
  with the result key. The provided ops are ping, read, and write.
- Failures return a generic NTSTATUS without stage codes. The driver creates
  no kernel thread, DPC, timer, work item, ISR/NMI callback, IDT/GDT/IRQ hook,
  device object, registry value, or saved state. It uses no `rdmsr`/`wrmsr`,
  `sidt`/`lidt`, `cli`/`sti`, or port-I/O instructions.
- The loader invokes `DriverEntry` through a manually built software KAPC on
  its own thread at PASSIVE_LEVEL, then unmaps the system-space view after the
  call returns.

## Build and static profile

The workspace build script `scripts/build-postbox.ps1` builds the release
driver with CrossWDK using clang-cl/lld, `-Os`, LTO, section garbage
collection, identical-code folding, and no unwind tables. The post-build scrub
keeps the normal `.text/.rdata/.data/.pdata` section names, zeroes the DOS stub,
sets the fixed relocation-free flags, and rejects a BASERELOC directory. The
release image is 12,288 bytes with four named sections and five CRT `.pdata`
entries. `PostboxApcEntry` RVA is embedded into the loader from `Driver.map`;
the driver has no named export.

The driver exposes no interrupt or stack-spoofing instrumentation. Its
`.pdata` contains only the compiler-rt runtime-function entries and it is not
registered in the kernel loaded-module inverted function table.

## Unfixed detection vectors

Project-level residual detection vectors for the current driver/loader design.
Status is Partial unless noted; these are not eliminated by the current code.

| ID | Unfixed vector / residual |
|---|---|
| FV-01 | Three signed provider drivers load/unload per clean run through volatile service keys (ImagePath+Type=1); image-load notifications, unload records, and the pre-arm cleanup watcher process remain. Loading `oracle` itself activates a vendor kernel timer/DPC pair, a processor-change callback, a power-state callback, and a vendor system thread. AWE replacement is not adopted. |
| FV-02 | Provider device opens and IOCTL/PTE-window bursts remain (reader init, writer PTE copies, oracle lock/unlock, shared-PT reset), plus the residue recovery-sweep read burst. |
| FV-03 | Provider `.sys` files remain on disk; encoded provider filenames, SHA-256 pins, service/device names, IOCTL codes, magic word, and path fallbacks are recoverable from the loader offline or at runtime. |
| FV-04 | Post-arm hard kill leaves services/keys, loaded provider drivers, the 4 KiB NX config pool block, and the SEC_IMAGE view until next-run adoption/sweep/reboot; the dead run's config pool block is not freed by the next run; the sweep only matches same-image present-page views. |
| FV-05 | SeLoadDriverPrivilege and SeDebugPrivilege enable/restore token adjustments and LUID names remain observable. |
| FV-06 | The boot trampoline still uses a transient KUSER_SHARED_DATA supervisor PTE window during setup/teardown; no explicit user-mode TLB invalidation; setup-kill residue remains until next-run scrub/reboot. |
| FV-08 | The boot window pages are mapped RX/RW briefly during setup/teardown; setup-kill can leave stale boot slots until next-run scrub/reboot. |
| FV-10 | The orphan SEC_IMAGE system-space view has no KLDR/PsLoadedModuleList entry or DriverObject; it remains discoverable by kernel PTE/PFN/section scanners while armed and after hard kill. |
| FV-11 | The config page carries layout magic, target, nonce, key schedule, layout, API table (`+0x200`), KAPC (`+0x800`), and status (`+0x900`); derived keys dwell on the driver stack during the batch; the during-entry window remains until the page is wiped and freed. |
| FV-13 | The KAPC in the loader's own thread points NormalRoutine into the view and is visible in APC/stack state during entry; the timeout-unlink path is not covered by normal live runs. |
| FV-16 | Static shape retains five CRT `.pdata` entries, the fixed config-magic compare helper, and unregistered `PostboxApcEntry`/`DriverEntry` frames; entry symbols are stripped. |
| FV-17 | Residual is non-job/debug source only; the release job entry performs no driver-side ntoskrnl scan. |
| FV-18 | Driver EPROCESS/KPROCESS fields and loader KAPC KTHREAD/ApcState offsets are build-specific to Windows 10 19041/19045 with runtime guards only. |
| FV-21 | While armed, the RW/NX `.data` page becomes dirty with compiler-rt metadata and register/stack spills (no PTE-base cache globals); hard kill leaves the view pages. |
| FV-23 | Debug/legacy source paths (Process/Scan/Mem verifiers) remain in source; the release binary still contains only job code after LTO/GC. |
| FV-25 | Standard ChaCha20/SipHash-2-4 code shapes and fixed masked protocol constants remain as static fingerprints. |
| FV-28 | Single-process job path is fixed; residual is legacy controller source/docs only. |
| FV-32 | Job-only validation order is fixed; residual is non-job development build ordering only. |
| FV-35 | Static bulk remains: loader 154,112 bytes with code-byte noise and runtime-decoded high-signal strings; Driver 12,288 bytes. |
| FV-41 | Same orphan system-view exposure as FV-10: file/section provenance, incomplete orphan coverage without residue, and provider telemetry remain; hard-kill leaves the view until a same-image sweep. |
| FV-42 | Open: the view is not in the loaded-module inverted function table; standard stack walkers see truncated/leaf-fallback traces during entry; raw RIP/stack still exposes the view while armed; no stack spoofing or safe public table registration is used. |
| FV-43 | Residue recovery still reads about 1,905 table + 256 content pages (batched into far fewer writer IOCTLs) and consumes about 2,161 one-shot PTE-window slots. |
| FV-47 | PTE-window reads consume monotonic window slots with per-page set/clear operations; no slot reuse; single-page read/wipe floor remains. |
| FV-39 | Accepted / not fixable: OS-owned telemetry (process creation, image-load notifications, registry auditing, Prefetch/Amcache/ShimCache/BAM/SRUM, ETW, CodeIntegrity logs). |
| FV-44 | Accepted: named notification event `\BaseNamedObjects\MpJobSingleInstanceLock` is observable while a loader runs. |
| FV-45 | Accepted: zero DOS stub/Rich header, unsigned binaries, missing VERSIONINFO/loader import table, Driver four named sections and five CRT `.pdata` entries. |

Additional validation gap: the lab guest has no active EDR/detector, so the live
detector-baseline matrix is unvalidated. Provider/service lifecycle policy and
history-rewrite decisions remain open.

## Tests

Host tests live under `tests/host/` and are built and run by the workspace
`scripts/run-unit-tests.ps1`: `kf_driver_tests`, `kf_f1_job_tests`, and
`kf_mapload_tests`.
