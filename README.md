# InnerOS Loader

![InnerOS Banner](https://i.imgur.com/dEPe7Hf.png)

---

## About InnerOS

[InnerOS](https://netham45.org/inneros.html) runs unmodified x86-64 Linux distributions and applications on PlayStation 5 without replacing GameOS. A modified Linux Kernel Library (LKL) provides Linux syscalls, process semantics, and memory management while GameOS handles scheduling and hardware access. Linux code executes directly on the console's x86-64 processor.

The PS5 configuration runs as a foreground game session, with a Linux desktop, graphics, audio, input, storage, and networking provided through the InnerOS components. FreeBSD is also supported as a development host. InnerOS releases are free; [Patreon](https://www.patreon.com/InnerOS) is an optional way to support development.


---

## About This Repo

**InnerOS-Loader** contains the PS5 kernel module loader used as the source for InnerOS's production loader. It installs a kernel-resident module after the console's hypervisor has been disabled, manages its mappings and initialization, and provides the entry point used to start the InnerOS core.

The production `loader.elf` is built by [InnerOS-Kernel](https://github.com/netham45/InnerOS-Kernel), which checks out a pinned revision of this source and applies its InnerOS-specific loader patches. [InnerOS-Launcher](https://github.com/netham45/InnerOS-Launcher) then bundles that loader with the Linux core and the other runtime components. The public launcher handles normal sessions; this repository is for loader development.

The loader targets retail PS5 firmware **10.60**.

---

## Technical Usage

### Build the loader

Install the PS5 Payload SDK and a compatible C toolchain, then run:

```sh
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
make module_loader.elf
```

For the native tests of the loader's module format, mapping checks, and state machine:

```sh
make host-smoke
```

### InnerOS integration

The production loader is assembled in the kernel repository using:

- [`ps5/build_module_loader.py`](https://github.com/netham45/InnerOS-Kernel/blob/master/ps5/build_module_loader.py) to build from a pinned copy of this source.
- [`ps5/release/loader.json`](https://github.com/netham45/InnerOS-Kernel/blob/master/ps5/release/loader.json) to select the release patches and options.
- [The kernel loader workflow](https://github.com/netham45/InnerOS-Kernel/blob/master/.github/workflows/loader.yml) to publish `loader.elf` with its build manifest.

In the release configuration, the loader reads the core from `/data/inneros/core/lkl-core-ps5.blob` and session options from `/data/inneros/core/session.cfg`. The launcher stages these files and handles kernel initialization as part of starting a Linux session.

This code uses firmware-specific kernel interfaces and requires a compatible jailbroken console with kernel read/write access and the hypervisor disabled.

---

## Credits

PS5 platform and hypervisor groundwork comes from [Byepervisor-Reborn](https://github.com/PS5Dev/Byepervisor-Reborn) and the wider PS5 homebrew community.

License: **GPL-3.0-or-later**. See [COPYING](COPYING) and the source headers for copyright notices.

