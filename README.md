### Driver
Engine-ci is the job-only Windows x64 kernel driver. It is a one-shot manually mapped payload: the loader supplies the job config and API table, invokes DriverEntry through a software KAPC on its own thread, and unmaps the SEC_IMAGE system view after entry returns. It refuses normal SCM loading, validates the image layout and job config, copies the config and API table to the kernel stack and wipes the page copies, runs the sealed read/write job batch inline, and wipes keys and buffers on every return path. For the MSVC implementation, check out this [branch](https://github.com/local/KernelDriver/tree/MSVC).

The driver contains no kernel thread, DPC, timer, work item, interrupt hook, device object, registry value, or saved state. It uses no MSR or IDT/GDT instructions.

### User
The user-mode controller was removed with the job-only profile; the loader handles single-process job batches and provider setup.

### Unfixed detection vectors
The remaining detection surface is mostly in the loader and provider lifecycle: signed vendor drivers are loaded and unloaded per run through volatile service keys, with the pre-arm cleanup watcher, device opens, and IOCTL bursts. Loading oracle also activates its own vendor timer/DPC objects, processor-change and power callbacks, and a vendor system thread.

The job image is an orphan SEC_IMAGE system view with no KLDR entry, so privileged or high-IRQL memory scanners can inspect it while armed, and stack walkers see a truncated trace because the view has no registered unwind table. A hard kill leaves the view, services, and config pool block until the next run or reboot. Config/KAPC data and derived keys exist during entry, and residue recovery sweeps still perform provider reads.

OS-owned telemetry, the named single-instance event, and the scrubbed unsigned PE metadata remain accepted residual signals. The live detector baseline has not been validated because the lab guest has no active detector.
