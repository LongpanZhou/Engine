# mapload

One-command manual mapper for the KernelForge lab. It starts three vendor-signed provider drivers,
clears the VA read ladder, maps a `.sys` into kernel memory, applies relocations/imports, and calls
the entry. The current product payload is the one-shot job-only driver: one map, one entry, N jobs,
one teardown. Only signed drivers are involved; there is no self-signed or test-signed fallback.

## Build

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-postbox.ps1
```

No flags. The script builds the job-only `Driver.sys` in
`Engine-ci\Driver\build-postbox-job-only\`, computes its FNV-1a build hash, and rebuilds
`mapload.exe` with that hash in `out\build\release\mapload\`. Unchanged sources produce
byte-identical binaries. The Driver compiles its freestanding unity source with MSVC `cl.exe`
14.44 (`/O1 /Ob1 /Oi- /GR- /EHs-c- /GS- /Gy /Brepro /Zc:threadSafeInit-`) and links it with
MSVC `link.exe` 14.44 (`/DRIVER /FIXED /SUBSYSTEM:NATIVE,10.0 /OPT:REF /OPT:ICF /NOCOFFGRPINFO
/EMITVOLATILEMETADATA:NO /Brepro /DEBUG:NONE /MANIFEST:NO /STACK:0x4000,0x1000`), producing the
MSVC DOS stub, an authentic Rich header with cl and linker records, non-paged runtime sections,
fixed relocation-free flags, Windows 10 OS/subsystem versions without the user-mode Terminal
Server aware flag, and a link-time PE checksum; `/INCLUDE:PostboxApcEntry` and
`/INCLUDE:PostboxViewData` keep the APC thunk and `.data` anchor from `/OPT:REF`. Both images
keep the deterministic `/Brepro` content-hash COFF timestamp. `scripts\pe-scrub.py` preserves
the linker DOS stub and Rich header, keeps standard section names and the `.pdata` EXCEPTION
directory, clears resource/debug metadata, scrubs static diagnostic strings, and writes the PE
checksum over the final image; `scripts\pe-scrub-driver.py` preserves the `Driver.sys` DOS stub
and Rich header, keeps linker-emitted section names, marks the non-discardable runtime sections
`IMAGE_SCN_MEM_NOT_PAGED`, clears the debug directory and REPRO payload, writes the PE checksum
over the final image, and sets the fixed relocation-free flags. The loader links with
`/NOCOFFGRPINFO /EMITVOLATILEMETADATA:NO` so no POGO section-contribution names or volatile
metadata reach `.rdata`. `/MANIFEST:NO` omits the empty manifest section and `MAPLOAD_JOB_ONLY=ON`
excludes the generic `mapper/map.cpp` implementation. The Driver uses freestanding memory
routines and has `.text`, `.rdata` (real unwind info), a 4-byte `.data` anchor page, and `.pdata`
(20 unwind entries exposed by the EXCEPTION directory). Protocol tags, domains, and masks derive
from the per-tree `POSTBOX_PROTOCOL_KEY` shared by the loader and driver builds; direct source
builds without the key leave the base constants unchanged.

Host tests:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run-unit-tests.ps1
```

## Quick start

```powershell
# from any directory
<workspace>\out\build\release\mapload\mapload.exe
```

A GUI-subsystem build has no console window and avoids the 19041 console-init crash seen when the
loader is launched from VMware guest operations; the build script uses it by default. stdout
redirection still works in the GUI build; interactive console output does not.

`--job-self` / `--job-pid ...` means: load `<workspace>\mapload.json`, run HVCI gate -> preflight
(whole-file driver hash) -> resolve ntoskrnl base -> single-instance event guard -> provider/ladder 1
-> orphan sweep only when adopted provider residue exists -> prepare job inputs and the
0x240-byte config/API v3 block in loader stack memory -> SEC_IMAGE
system view (KUSER boot window mapped on demand at the first kernel thunk call) -> warm/verify
fixed header and entry -> SealSetup (unmap boot window) -> KAPC entry (CallEntryApc validates
the config/API block's user VA and writes only the
16-byte bootstrap to the view control page after thread discovery/checks; PostboxApcEntry copies
the block to a kernel stack entry block, zeroes the loader stack block, and calls DriverEntry)
-> PASSIVE teardown
(unmap view, discarding its control page) -> verify results -> close event guard -> provider
teardown, all in one process. The pre-arm cleanup watcher runs with a bare command line; its
role marker and parent PID travel in a child-only environment entry. Thread discovery samples the
current processor number with RDTSCP when available (falling back to
`NtGetCurrentProcessorNumberEx`) and fail-closed validates alignment, lock and APC-list layout
before writing the view bootstrap or linking the KAPC. The job path skips `KfInit`
and the ROP ladders; the loader adopts already-loaded exact-hash provider services and only
unloads/deletes services it started/created this run. A no-argument run resolves the config, runs
the HVCI gate and early job-only hash refusal, and then refuses a job-only driver; pass a
`--job-*` mode.

```powershell
mapload.exe --check-config          # resolve config/defaults and exit
mapload.exe --sys X.sys             # override the payload
mapload.exe --provider pte          # pin the provider (only pte-win exists)
mapload.exe --job-self              # job batch against the loader's own buffer
mapload.exe --job-pid <pid> --job-address <hex> --job-size <n> \
            [--job-read] [--job-write]   # job batch against another process
```

`--job-self` defaults to a 0x100-byte read+write batch. The cross-process form requires
`--job-pid`, `--job-address`, `--job-size`, and at least one of `--job-read`/`--job-write`;
`--job-create-time` can override the create time normally queried from the target, and
`--job-fill` sets the cross-process write byte. `--job-controller` and `--job-handle` are
retired: passing either is refused with a message pointing at the single-process modes.

The job path runs the sealed batch inline in the mapped `DriverEntry` and then runs one PASSIVE
boot teardown that unmaps the system image view (discarding its control page) before result
verification. The view control page holds only the 16-byte entry bootstrap, KAPC and status
word; the config/API block stays in loader stack memory at the kill-test hold, its user VA is
handed to the entry KAPC inside the entry shot, and it reaches the kernel stack entry block only
through `PostboxApcEntry`, which zeroes the loader stack block. The staging buffer +0x800
region stays zero. The loader has no kernel pool config allocation for the job. It refuses `--canary`, `--verify`, `--pause-after-map`, `--noalign`,
and `--keep-provider`.

A dropped `.sys` (or any bare existing path argument) is treated as the payload. The loader must
already be elevated (it needs `SeLoadDriverPrivilege`); it does not relaunch itself. The console
stays open with the `RESULT: ...` verdict.

## mapload.json

All fields are optional in the parser. CLI flags override the file; actual provider
bring-up requires a complete `provider` role configuration.

```json
{
  "driver": "Engine-ci\\Driver\\build-postbox-job-only\\Driver.sys",
  "providers": ["pte"],
  "provider": {
    "reader": {
      "file": "reader.sys",
      "sha256": "<64-hex-sha256>",
      "service": "readerSvc"
    },
    "writer": {
      "file": "writer.sys",
      "sha256": "<64-hex-sha256>",
      "service": "writerSvc"
    },
    "oracle": {
      "file": "oracle.sys",
      "sha256": "<64-hex-sha256>",
      "service": "oracleSvc"
    }
  },
  "keep_provider": false,
  "canary": false,
  "verify": false,
  "pause_after_map": false
}
```

- `driver` is relative to the workspace root, or absolute. If omitted, the
  loader uses `Engine-ci\Driver\build-postbox-job-only\Driver.sys`
  (`--sys` overrides the config).
- `providers` is the ordered attempt list. Only `pte-win` remains; `pte`,
  `ptewin`, `pte-win` and `window` are accepted aliases. Any other name is
  reported as removed and the PTE-window provider is still used.
- `provider` supplies the three local provider role identities. The loader
  ships no built-in provider filenames, hashes, service names or device paths.
  Each role requires `file` (a `.sys` basename), `sha256` (64 hex characters)
  and `service`; `device` is optional and, when omitted, is derived as
  `\\.\<service>` for reader/writer (with a reader
  `\\?\GLOBALROOT\Device\<service>` fallback) and
  `\\?\GLOBALROOT\Device\<service>` for the oracle. A missing or malformed
  role fails closed before privilege elevation, watcher spawn or SCM work.
  The pre-arm cleanup watcher reloads `mapload.json` from the executable
  directory, so keep the job-run configuration next to `mapload.exe` for watcher
  cleanup.
- `keep_provider` leaves the three provider services installed for the next run.

> **Hard rule - signed providers only.** A provider must verify with `signtool verify /pa` against a
> real vendor or WHQL certificate. Self-signed, test-signed and unsigned providers are **prohibited
> in every environment**, including the lab and including short-lived debug builds. A
> test-signing-enabled guest is not permission: if the only way to run a step is to trust your own
> certificate, that step does not run.

## Provider path

`pte-win` is the only provider. It needs three vendor-signed drivers supplied
locally through the `provider` object in `mapload.json`:

- **reader**: leaks the self-map base from the live ntoskrnl image, resolved from
  `MmGetVirtualForPhysical`'s `48 BA <imm64> 48 C1 E2 19` immediate.
- **writer**: writes one 8-byte user PTE through that self-map and provides the
  physical-copy primitive.
- **oracle**: pins the source pages and returns page-aligned physical addresses
  and the page-lock cookie.

Provider `.sys` binaries are not bundled in this repository; place the configured
signed files in `mapload/resources/` or another provider lookup path listed
below. The loader checks each file against the configured SHA-256 pin and fails
closed on mismatch.

Oracle page locking pins the PTE source page and both boot trampoline pages as one
3-page locked group (one `PAGE_LOCK` and one `PAGE_UNLOCK`; clean-run oracle IOCTLs
5 -> 3).

mapload opens the configured reader, writer and oracle devices, walks
PML4/PDPT/PD/PT in user mode, then exposes `IProvider::ReadVA`/`WriteVA`.
`pa_rtl.cpp` is only a router over those calls. The fixed CR3 hint `0x1AD000` is
tried first; if the walk does not validate, the provider falls back to a bounded
PML4 self-reference scan limited by the pinned source slots.
`MAPLOAD_NO_CR3_HINT` skips the hint.

Every mapping is cleared in the same call: a present PTE left behind that points
at a reserved PFN bugchecks `0x1A/0x403` in `MiDeletePteRun` at process teardown.

Driver lookup order: `MAPLOAD_DRIVER_DIR`, `%ProgramFiles%\mapload\providers`,
`<workspace>\mapload\resources`, `<exeDir>\verified_mw1_export\drivers`,
`<workspace>\verified_mw1_export\drivers`, then
`.\verified_mw1_export\drivers`. A matching file with a bad hash fails closed.

Requirements: `SeDebugPrivilege` and `SeLoadDriverPrivilege`; all three configured
`.sys` files present in the job-only lookup order (`MAPLOAD_DRIVER_DIR`,
`%ProgramFiles%\mapload\providers`, or `<exeDir>\verified_mw1_export\drivers`),
plus a local `mapload.json` provider role configuration.
`SeLockMemoryPrivilege` is **not** required or enabled; oracle page locking
supplies the physical addresses and keeps the pages pinned. In the job-only
build the kmap layer uses only the transient on-demand KUSER supervisor window
for section map/warm/teardown thunk calls and the SEC_IMAGE system view; it
allocates no kernel pool backing. The locked loader spacing pages hold the boot
thunks and are wiped, unlocked and freed at teardown. Config/API is prepared in
loader stack memory and its user VA is passed to the entry KAPC inside the entry
shot; the staging buffer +0x800 region stays zero.

`MmMapIoSpace` cannot map page-table PFNs on Windows 10 1803+, so the PTE-window
provider never routes a page-table page through it; it edits the user PTE
directly.

## Payload requirements

- ntoskrnl-only imports; ordinals are rejected.
- Base relocations must be present for generic pool/global-PTE payloads; the
  loader applies them for the final image base and verifies the first published
  DIR64 through the provider. Job payloads map as a SEC_IMAGE system view and
  must be relocation-free and fixed (`RELOCS_STRIPPED`, `DYNAMIC_BASE` clear,
  zero DIR64/BASERELOC/.reloc/.refptr); relocation-bearing job images are
  rejected fail-closed. The loader warms retained pages, leaves header ImageBase
  at preferred `0x140000000` without writing page 0, and verifies header/entry
  through the provider.
- Job payloads are called with a NULL `DriverObject` and the kernel stack entry
  block in the `RegistryPath` slot (arg 2), copied by `PostboxApcEntry` from the
  loader's stack config/API block via `MmCopyVirtualMemory` (the loader block is
  zeroed through the reverse copy before `DriverEntry`). The payload must be the
  job-only build and must match the loader's embedded driver hash. The loader
  inserts a manually built KAPC in its own thread; the driver's `PostboxApcEntry`
  normal-routine RVA is embedded at build time from `Driver.map`
  (`POSTBOX_APC_THUNK_RVA`), so the driver carries no named export. No kernel
  thread, event, wait object, or thread handle is created. The job config also carries the loader-resolved ntoskrnl
  base, `PTE_BASE`, and PfnDatabase `PteAddress` column base; the driver
  validates them and does no ntoskrnl signature scan. The job image must be
  backed by the SEC_IMAGE system view.
- Non-job development payloads still take the generic entry path
  with a NULL `DriverObject` and an optional canary page in arg 2.
- The supported and only Engine-ci profile is the job-only build.

## Evidence / logs

Every run logs to stdout only; redirect stdout to capture a run log. The loader
does not create a log file. `--help`/`--version` print without starting a run.
