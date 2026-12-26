# Mori Installer

The installer of the Mori desktop: it opens full screen when a live session starts, with the choice to try the system first, and it partitions, optionally encrypts with LUKS2, copies the live system onto a disk, creates the first user and installs the boot loader. The work is done as root by `cutefish-installer-service`, a D-Bus activated system service that only runs from a live medium.

The installer erases the chosen disk, encrypts it if asked to, copies the live image onto it, creates
the first user and installs the boot loader. The work is done as root by
`cutefish-installer-service`, a D-Bus activated system service, which only
runs from a live medium.

## Dependencies

The installer uses cutefish-toolkit; GoogleTest for the tests. At run time
the service needs util-linux, fdisk, e2fsprogs, dosfstools, squashfs-tools, dmsetup and
cryptsetup-initramfs.

```sh
sudo apt install cmake pkg-config libgtest-dev
```

## Build and install

```sh
mkdir build
cd build
cmake -DCMAKE_INSTALL_PREFIX=/usr ..
make
sudo make install
```

## Tests

```sh
cmake -DBUILD_TESTING=ON ..
make
ctest --output-on-failure
```

## License

BSD-3-Clause; see [LICENSE](LICENSE).

## Part of Mori OS

Mori OS is a personal Linux distribution for people at home on a Mac. Its desktop
is derived from the [Cutefish](https://github.com/cutefishos) desktop, and this
repository is Mori's copy of
[`cutefishos/cutefish-installer`](https://github.com/cutefishos/cutefish-installer).

**Naming.** The service name, the D-Bus interface and the `.desktop` file identifiers are kept; the strings the installer shows about itself are Mori's.

**Provenance.** No commit was rewritten and no licence header was changed during
the migration, so `git log` and `git blame` in this repository still name the
original authors. The licence terms of each component and the record of what Mori
is built on live in
[`mori-os`](https://github.com/Morii-OS/mori-os) — see
[docs/architecture.md](https://github.com/Morii-OS/mori-os/blob/main/docs/architecture.md)
for how the pieces fit.

**Build.** This repository is compiled and tested by Mori's own continuous
integration, the reusable workflows in
[`Morii-OS/.github`](https://github.com/Morii-OS/.github), against Mori sources on
every push and pull request.

**Status.** Mori CI builds it and runs its 43 tests on every push and pull request. Mori publishes no download yet - no APT repository, no signing key of its own, no ISO to install from - so the way to use it is to build it from source.

**Contributing.** [How to send a change](https://github.com/Morii-OS/.github/blob/main/CONTRIBUTING.md) - [build guide](https://github.com/Morii-OS/mori-os/blob/main/docs/building.md) - [where to ask](https://github.com/Morii-OS/.github/blob/main/SUPPORT.md)
