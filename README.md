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

The current design still leaves these detection surfaces (grouped summaries with register IDs in parentheses):

### Provider lifecycle, registry, and loader files
- Each clean run loads and unloads three signed provider drivers through volatile service keys (`ImagePath` + `Type=1`), leaving registry callback/auditing telemetry, image-load/unload notifications, device opens, and IOCTL/PTE-window bursts. A short-lived pre-arm cleanup watcher process is also created (FV-01/02/05).
- Loading `oracle` itself activates vendor-internal kernel timer/DPC objects, a processor-change callback, a power-state callback, and a vendor system thread on standard Windows 10/11. The loader's HELLO/LOCK/UNLOCK IOCTLs add no more interrupt objects and do not invoke VMX/SVM/CR4/SIDT/MSR helpers, but these vendor load-time artifacts remain while oracle is loaded (FV-01).
- Provider `.sys` files remain on disk, and the loader contains recoverable encoded names, SHA-256 pins, service/device names, IOCTL codes, magic constants, and fallback paths. Encoded metadata and code-byte noise still add static bulk (FV-03/35).
- After the pre-arm watcher is disarmed, a hard kill leaves provider services/keys, loaded drivers, the 4 KiB NX config pool block, and the SEC_IMAGE view until next-run adoption/sweep/reboot; the dead run's config pool block is not freed by the next run. The recovery sweep only matches same-image present-page views (FV-04/10/41).

### Armed driver window and memory
- The driver image is an orphan SEC_IMAGE system-space view with no KLDR/PsLoadedModuleList entry or DriverObject. While armed, kernel PTE/PFN/section scanners and high-IRQL/NMI/hypervisor memory samplers can inspect its executable pages, headers, and file/section provenance (FV-10/41).
- Standard kernel stack walkers see truncated/leaf-fallback traces because the view is not in the loaded-module inverted function table; raw RIP and return addresses still expose the view while armed. No stack spoofing or fake unwind/KLDR registration is used (FV-42, open; FV-16).
- The KAPC lives in the loader thread's APC/stack state during entry and points NormalRoutine into the view; the timeout-unlink path is not exercised by normal runs. Loader KAPC walking and driver EPROCESS fields still depend on 19041/19045 offsets with runtime guards (FV-13/18).
- The config page holds key schedule/layout/API table/KAPC/status; derived keys dwell on the driver stack during the batch until stack/page wipes complete. While armed, `.data` becomes dirty with compiler-rt metadata and spills; hard kill leaves view pages (FV-11/21).
- Crypto/protocol constants are masked, but standard ChaCha20/SipHash code shapes and fixed masked constants remain recognizable (FV-25).

### Boot window and PTE-window floor
- Setup/teardown still map the transient boot trampoline into the KUSER_SHARED_DATA supervisor PTE window; there is no explicit user-mode TLB invalidation, and a setup-time kill can leave stale boot slots until next-run scrub/reboot (FV-06/08).
- PTE-window reads consume monotonic window slots with per-page set/clear operations and no slot reuse; the recovery sweep still reads about 1,905 table + 256 content pages (batched into far fewer writer IOCTLs) and consumes about 2,161 one-shot slots (FV-43/47).

### Accepted / not fixable
- OS-owned telemetry (process creation, image-load notifications, registry auditing, Prefetch/Amcache/ShimCache/BAM/SRUM, ETW, CodeIntegrity logs) remains outside loader control (FV-39).
- The single-instance named event `\BaseNamedObjects\MpJobSingleInstanceLock` is observable while a loader runs (FV-44).
- PE scrub anomalies remain deliberate tradeoffs: zero DOS stub/Rich header, unsigned binaries, missing VERSIONINFO/loader import table, Driver four named sections, and five CRT `.pdata` entries (FV-45).

Rows that remain Partial only because of non-job/debug source paths or host-build legacy include FV-17, FV-23, FV-28, and FV-32; the release job path itself is fixed for those.

Validation gap: the lab guest has no active EDR/detector, so the live detector-baseline matrix is unvalidated. Provider/service lifecycle policy and history-rewrite decisions remain open.

## Tests

Host tests live under `tests/host/` and are built and run by the workspace
`scripts/run-unit-tests.ps1`: `kf_driver_tests`, `kf_f1_job_tests`, and
`kf_mapload_tests`.
