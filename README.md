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

## Tests

Host tests live under `tests/host/` and are built and run by the workspace
`scripts/run-unit-tests.ps1`: `kf_driver_tests`, `kf_f1_job_tests`, and
`kf_mapload_tests`.
