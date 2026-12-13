# Build, SBOM and signing (summary; exact commands with pass criteria are in docs/V2_MANUAL_CHECKS.md, WS-H)

Nothing in this folder was built on the authoring machine. The sensor is a separate package with its own SBOM:

- Rust: `cargo cyclonedx --format json --all` in `sensor/` (CycloneDX) and `cargo deny check licenses` (MIT, ISC, BSD, Apache-2.0, 0BSD, Unlicense only; the one GPL-2.0 object is `ctsensor.bpf.c`, required by the kernel for LSM programs, and ships as a data file).
- Windows: driver built with the WDK (`msbuild ctfilter.vcxproj /p:Configuration=Release`), signed through Microsoft attestation signing (Partner Center, EV certificate), an MSI (WiX; the fragment is not written yet, see the manual check) installs the service (recovery: restart after 1 s) and the driver.
- macOS: `xcodebuild` the system extension, sign with the Developer ID and the Endpoint Security entitlement, notarise (`xcrun notarytool submit`), deploy with the MDM profile.
- Linux: `clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c bpf/ctsensor.bpf.c -o ctsensor.bpf.o`, `bpftool gen skeleton`, package as deb/rpm with the unit file.
