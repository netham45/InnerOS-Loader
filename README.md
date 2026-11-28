# Standalone PS5 Module Loader — retail 10.60

## Contents

- `phase3_runtime1060.c`: userland entry point and module lifecycle
- `loader_bootstrap1060.inc`: **new** post-resume scratch-page mapping, direct
  kernel-call bootstrap, kernel allocations, and code-page journal generation
- `loader_runtime_support1060.inc`: only the shared temporary route, locator,
  and attachment helpers needed by the loader (extracted from Phase 2)
- `phase2_router1060.c`, `phase3_module1060.c`: unchanged existing format,
  generation/ownership contracts, module routing and SHA-256 validation
- `phase3_hello.blob`: the separately loaded 64 MiB demo module file
- `phase3_smoke.c`: offline blob, mapping-layout, and state-machine tests
- `include/`, `firmware_profile1060.c`, `kdlsym.c`, `paging.c`, `util.c`:
  retail 10.60 profile and kernel/firmware helpers

No `break_hv_payload`, `hv_1060.c`, `main.c`, carrier ELF, or hypervisor payload
is required to **build** this tree. The runtime still requires the hypervisor
to have been disabled by a separate, compatible payload on the same boot and
requires functional PS5 kernel read/write primitives.

## Build

Requires a PS5 Payload SDK installation and a C toolchain. This archive does
**not** contain a prebuilt PS5 ELF because the SDK was unavailable when it was
packaged.

```sh
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
make release
```

Outputs:

```
module_loader.elf    # standalone runtime for a PS5 ELF loader
phase3_hello.blob    # the demonstration module file (also included here)
```

To run the host-only tests (no PS5 SDK needed):

```sh
make host-smoke
```

## Usage

1. Use your **separate** Byepervisor-Reborn build to defeat the hypervisor;
   complete rest/resume first. No module-loader-enabled carrier is required.
2. Copy `phase3_hello.blob` to the PS5 at
   `/data/module-loader/phase3_hello.blob` (create the directory if necessary).
   This path can be overridden at compile time via `PHASE3_BLOB_PATH`.
3. Execute `module_loader.elf` in a fresh post-resume payload process. It
   checks the retail 10.60 profile and stock syscall entries, then prepares
   its own kernel mappings, allocations, and page journal.
4. The loader validates the full module file, copies and verifies its image,
   publishes RX code pages, attaches a process-local syscall vector, calls
   init (private syscall 500) and hello (private syscall 504), then restores
   the original process vector. It keeps the module backing pinned for later
   discovery, just like the original Phase 3 demo.

The loader stores its own retained locator in the kernel data cave at the
original Phase 2 offset. This is a loader-owned record **created after**
Byepervisor, not an input that Byepervisor has to provide. A subsequent run
can rediscover a detached PREPARED module, but refuses an already-initialized
module or an unexpected/corrupt locator. Run only one loader instance at a
time; it is not a concurrent module manager.

## What changed from the combined repo

The original `phase3_runtime_release.elf` rejected an unprepared console
because `hv_1060.c` had to create an executable scratch page, prepare the
reserved CFI pages, allocate three blocks (`code`, `state`, `clone`), and
write a flexible mapping journal **before** the rest/resume transition.

The standalone runtime now owns those operations:

- Initializes the kernel page-table DMAP from the live proc-0 pmap.
- Creates its executable scratch page via the original 16 KiB pipe-buffer
  approach; validates and makes the page and required CFI mappings writable
  and executable after rest/resume.
- Performs an all-core guest-TLB/instruction synchronization through the
  existing temporary stock CFI thunk before running code from that page.
- Calls the 10.60 kernel allocator through a temporary **process-private**
  syscall vector, requests code/state/clone backing, and retries allocations
  where broad mappings cannot support the required 4 KiB page journal.
- Journals every code-page mapping and validates readback, then hands the
  resulting prepared record to the existing Phase 3 installer.
- Does not read carrier-created runtime-exec/preallocation records.

Because the kernel and SDK are highly firmware-specific, the code remains
**only for regular retail 10.60**: firmware `0x10600006`, SoC `0x00840f80`,
16 CPU profile. Not PS5 Pro, not another firmware.

## Limitations

The original loader implements a **single demonstration module** with a
fixed on-console blob path; it is not a general multi-module service. It does
not implement unloading, freeing pinned backing, concurrent loader execution,
or automatic recovery from a failed kernel mapping or CFI restoration. It
cannot safely recover from every failure path. The original accepted live
Phase 3 run exercised the *combined carrier* on one console; it does **not**
validate this new standalone bootstrap.

## Provenance and license

Extracted from
[Byepervisor-Reborn-Module-Loader](https://github.com/netham45/Byepervisor-Reborn-Module-Loader),
which derives from [PS5Dev/Byepervisor-Reborn](https://github.com/PS5Dev/Byepervisor-Reborn)
and earlier GPL-3.0 PS5 homebrew projects. The original loader state-machine,
module decoder, and firmware offsets were carried over. GPL-3.0 license text
is in `COPYING`; retain upstream notices and attributions when redistributing.
