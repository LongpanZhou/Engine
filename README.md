### Driver
Engine-ci is the job-only Windows x64 kernel driver. It is a one-shot manually mapped payload: the loader supplies the job config and API table, invokes DriverEntry through a software KAPC on its own thread, and unmaps the SEC_IMAGE system view after entry returns. The loader writes the config, API table, KAPC and status into the view's private writable `.data` page. It refuses normal SCM loading, validates the image layout and job config, copies the config and API table to the kernel stack and wipes the page copies, runs the sealed job batch inline, and wipes keys and buffers on every return path. It contains no kernel thread, DPC, timer, work item, interrupt hook, device object, registry value, or saved state, and uses no MSR or IDT/GDT instructions.

### User
There is no user-mode application in the current job-only profile; the loader handles single-process job batches and provider setup.

### Features

| Feature | Explanation |
|---|---|
| Manual map only | The driver refuses a normal SCM load and expects a loader-supplied job config plus a SEC_IMAGE system-space view. It creates no `DriverObject`, device object, or registry value. |
| No imports | The PE import directory is empty. External kernel APIs are resolved by the loader and passed to the driver through the API table. |
| No exports | There is no export directory. The loader obtains `PostboxApcEntry` from `Driver.map` and embeds its RVA. |
| One-shot execution | The loader invokes `DriverEntry` through a software KAPC on its own thread; the driver runs the sealed batch inline and returns. There is no unload path or saved state. |
| No persistent kernel objects | No kernel thread, DPC, timer, work item, IRP hook, callback, or persistent allocation survives the call. |
| Interrupt and MSR hygiene | No `rdmsr`/`wrmsr`, `sidt`/`lidt`, `cli`/`sti`, port I/O, IDT/GDT/IRQ hook, or NMI/DPC/ISR callback is used. |
| Stack behavior | The driver runs on the loader thread's real kernel stack. No stack spoofing, fake unwind entry, or fake KLDR registration is performed. |
| Image protection check | `ProtectImageSectionsLayout` verifies each retained section's PTE protections through the loader-supplied PTE self-map base: text is RX, writable sections are RW/NX, and read-only sections are R/NX. |
| On-demand boot window | The two-page KUSER_SHARED_DATA supervisor trampoline is mapped on first kernel-thunk use (after provider bring-up, ladder 1, orphan sweep and job preparation), removed by `SealSetup` before job entry, and remapped only for normal teardown. |
| View-resident config page | Config, API v3, KAPC and status live in an exclusive private writable `.data` page of the mapped Driver view; the loader has no separate kernel pool config allocation or free. |
| Physical and virtual memory core | Source helpers cover physical/virtual R/W, page-table walking, and self-map translation; they compile only in DEBUG builds. The job-only release path keeps PTE layout verification and uses the loader-supplied `MmCopyVirtualMemory` thunk for data copies. |
| Kernel API table | Loader-supplied API v3 passes resolved pointers for `PsLookupProcessByProcessId`, `ObfDereferenceObject`, `MmCopyVirtualMemory`, `PsGetCurrentProcess`, `PsGetProcessId`, `PsGetProcessCreateTimeQuadPart`, and `PsGetProcessImageFileName`; the driver performs no ntoskrnl export scan and carries no EPROCESS offset walk. |
| Cross-process jobs | Targets are resolved by PID, checked against `CreateTime`, and released on every exit path. Data moves through kernel-mode copies without opening the target with `PROCESS_VM_READ`. |
| Job encryption and integrity | Sealed batch and per-job data regions use ChaCha20 encryption and SipHash-2-4 authentication; result data and result records are authenticated separately. |
| Key and buffer wiping | The master key stays in the loader; the driver receives only the derived schedule, copies config and API data to the stack, wipes page regions and the dead KAPC slot immediately, and wipes stack config key/layout fields, MAC and keys as soon as they are dead. Failed-entry cleanup wipes the view config/KAPC/status region through the provider VA layer before the view is unmapped. |
| String and constant masking | Compile-time string codec and runtime-masked protocol tags and crypto constants avoid plaintext high-signal strings; the loader reuses one masked ChaCha implementation and masks oracle protocol words. Whole-image or `.text` encryption is not used. |
| Scrubbed PE metadata | The image is relocation-free and fixed with a standard DOS stub, normal section names, no VERSIONINFO, no imports/exports, and no relocations. Custom freestanding memory routines remove the WDK CRT objects; the image has `.text`, `.rdata`, and a minimal `.data` anchor page (one retained 4-byte value, RW/NX in the view), with no `.pdata` and no exception directory. |
| Static build profile | Job-only unity build with LTO, section garbage collection, identical-code folding, no unwind tables, and a direct `DriverEntry` PE entry. |
| Failure handling | Every failure returns a generic failure status without stage codes. |

### Unfixed detection vectors
The remaining detection surface is mostly in the loader and provider lifecycle: signed vendor drivers are loaded and unloaded per run through volatile service keys, with the pre-arm cleanup watcher, device opens, and IOCTL bursts. Loading oracle also activates its own vendor timer/DPC objects, processor-change and power callbacks, and a vendor system thread. The pre-arm watcher runs with a bare `"<exe>"` command line; its role marker and parent PID travel only in a child-only environment entry whose value must match the actual parent PID.

The job image is an orphan SEC_IMAGE system view with no KLDR entry, so privileged or high-IRQL memory scanners can inspect it while armed, and stack walkers see a truncated trace because the view has no registered unwind table. A hard kill leaves the view (including its private config page), services, and service keys until the next run or reboot. Config/KAPC data and derived keys exist during entry, and residue recovery sweeps still perform provider reads. The KUSER supervisor window is absent during provider bring-up, ladder 1, sweep, and job preparation, appearing only for actual kernel thunk calls during mapping/warm and normal teardown.

OS-owned telemetry, the named single-instance event, and the scrubbed unsigned PE metadata remain accepted residual signals. The live detector baseline has not been validated because the lab guest has no active detector.
