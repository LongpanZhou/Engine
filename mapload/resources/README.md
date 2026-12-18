# Provider resources

The mapper's `pte-win` provider needs three vendor-signed drivers, configured
locally through the `provider.reader`, `provider.writer` and `provider.oracle`
objects in `mapload.json`.

Provider `.sys` binaries are not redistributed in this repository. Place files
matching your local `file`, `sha256` and `service` entries in this directory (or
another provider lookup path documented in `mapload/README.md`). The loader has
no built-in provider filenames, hashes, service names or device paths and fails
closed when the configuration is missing, malformed, or a file hash mismatches.

Only vendor-signed drivers are supported. Self-signed, test-signed and unsigned
drivers are not accepted.
