### Driver
At some point in the future, once getting into more "Advanced" stuff this will not be maintained...
For MSVC implementation, you can checkout this [branch](https://github.com/local/KernelDriver/tree/MSVC).

The job-only driver is a one-shot manually mapped Windows x64 kernel payload. The loader supplies the job config and API table, invokes DriverEntry through a software KAPC on its own thread, and unmaps the SEC_IMAGE system view after entry returns. It refuses normal SCM loading, validates the image layout and job config, runs the sealed job batch inline, and wipes keys and buffers on every return path. It contains no kernel thread, DPC, timer, work item, interrupt hook, device object, registry value, or saved state, and uses no MSR or IDT/GDT instructions.

### User
This is the usermode application in ring3, which handles communication and lazy imports...
This will not be updated once getting into "Advanced" stuff

### Unfixed detection vectors
The remaining detection surface is mostly in the loader and provider lifecycle: signed vendor drivers are loaded and unloaded per run through volatile service keys, with the pre-arm cleanup watcher, device opens, and IOCTL bursts. Loading oracle also activates its own vendor timer/DPC objects, processor-change and power callbacks, and a vendor system thread.

The job image is an orphan SEC_IMAGE system view with no KLDR entry, so privileged or high-IRQL memory scanners can inspect it while armed, and stack walkers see a truncated trace because the view has no registered unwind table. A hard kill leaves the view, services, and config pool block until the next run or reboot. Config/KAPC data and derived keys exist during entry, and residue recovery sweeps still perform provider reads.

OS-owned telemetry, the named single-instance event, and the scrubbed unsigned PE metadata remain accepted residual signals. The live detector baseline has not been validated because the lab guest has no active detector.
