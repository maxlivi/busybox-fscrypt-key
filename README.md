# busybox-fscrypt-key

A BusyBox applet that creates, unlocks and locks native **fscrypt** directories (ext4/F2FS encryption, v2 policy) with a passphrase. No Go `fscrypt` tool (about 7 MB), no PAM, no extra libraries: about 3 kb added to the BusyBox binary.

```
busybox fscrypt_key unlock /data/private
Passphrase:
unlocked
```

It is meant for small systems (initramfs, rescue images, static BusyBox userlands) that need to open an encrypted directory at boot. A **standalone static binary**, `fskey`, does the same without BusyBox, for emergencies (see `standalone/`).

## How it works

With fscrypt the kernel does all the encryption. The userspace side only keeps the key:

1. `init` creates a random 64-byte master key, gives it to the kernel (`FS_IOC_ADD_ENCRYPTION_KEY`) and sets a v2 policy on an empty directory: AES-256-XTS for contents, AES-256-CTS for names, 32-byte padding.
2. The master key is saved in a small **key file**, masked with a key derived from the passphrase with **yescrypt** (256 MiB, about 1 s).
3. `unlock` unmasks the key and gives it to the kernel. The kernel answers with the key identifier: if it is not the one stored in the directory policy, the passphrase was wrong, the key is removed again and the command fails. No other check value is stored.

Changing the passphrase rewrites only the key file: no data is re-encrypted.

yescrypt is the one already in BusyBox's libbb (used by `cryptpw`), so the applet adds no crypto code. It is memory-hard like Argon2 and is the default password hash on Debian, Fedora and others.

## Key file

Default `DIR.fskey`, next to the directory (mode 600). One line of text:

```
fskey1 $y$jDT$<salt> <128 hex digits>
```

The hex digits are the master key XOR SHA-512(yescrypt string for the passphrase and that setting). The yescrypt cost is stored in the file (`jDT` = 256 MiB), so it can be changed later with `passwd`.

Without the passphrase the file is useless, so it can live next to the data and in backups. **Without the file the data is lost**: keep it.

The format is not compatible with Google's `fscrypt` tool (on purpose: no metadata directory, no protectors, one file per directory).

## Install

Prebuilt static binaries for Linux x86-64 are attached to each [GitHub release](https://github.com/maxlivi/busybox-fscrypt-key/releases): `busybox-linux-amd64` (BusyBox built with uClibc-ng, including `fscrypt_key`) and `fskey-linux-amd64` (the standalone tool), with `SHA256SUMS`.

To build your own, copy the applet into a BusyBox source tree:

```
cp fscrypt_key.c /path/to/busybox/util-linux/
```

or apply the patch (same file), also usable as a quilt patch:

```
cd /path/to/busybox
patch -p1 < 02-fscrypt-key-applet.diff
```

Then enable it and build:

```
make menuconfig     # Linux System Utilities -> fscrypt_key
make
```

It needs BusyBox's own yescrypt (`CONFIG_USE_BB_CRYPT_YES`, under Login/Password Management Utilities). The `//config:`, `//applet:`, `//kbuild:` and `//usage:` comments at the top of the file are picked up by the BusyBox build automatically: nothing else in the tree needs editing.

When updating BusyBox from git, copy the file (or re-apply the patch) **before** `make oldconfig`, otherwise the `FSCRYPT_KEY` option is dropped from `.config`.

Tested with BusyBox 1.39.0 (git), built statically with uClibc-ng (Bootlin toolchain, gcc 15), on Linux 7.3.

## Usage

```
fscrypt_key init|unlock|lock|passwd|status DIR [KEYFILE]

    init    encrypt empty DIR with a new random key
    unlock  add the key to the kernel
    lock    remove the key (all users)
    passwd  change passphrase (rewrites KEYFILE only)
    status  show whether DIR is unlocked
```

`KEYFILE` defaults to `DIR.fskey`. Needs root for `lock` (the key is removed for all users).

The passphrase is taken from, in order:

1. the `FSCRYPT_PASSPHRASE` environment variable (the new one for `passwd`: `FSCRYPT_NEWPASS`);
2. a prompt with echo off, if stdin is a terminal (asked twice for a new passphrase);
3. one line from stdin otherwise (pipes and scripts).

An empty or missing passphrase is refused.

`lock` with files still open answers `files still in use`: the directory stays partially locked (`status` says so) until they are closed and `lock` is run again.

Example, a whole boot script:

```
fscrypt_key unlock /media/data/SAFE || fscrypt_key unlock /media/data/SAFE || exit 1
```

## Standalone `fskey`

`standalone/` holds `fskey`, the same tool as a small static program (about 110 kb with musl): same commands, same key file, same messages. It does not need BusyBox, so it can open the directories from any Linux system if the BusyBox binary is missing or broken.

```
cd standalone
./build.sh                                  # musl-gcc -static
EXTRA_CFLAGS="-isystem /path/to/kernel-headers" ./build.sh
sudo ./test.sh ./fskey                      # cross-check against busybox fscrypt_key
```

musl-gcc often does not see the kernel headers (`linux/fscrypt.h`): point `EXTRA_CFLAGS` at a directory holding `linux/`, `asm/` and `asm-generic/`.

yescrypt comes from the reference implementation, [openwall/yescrypt](https://github.com/openwall/yescrypt) (`standalone/yescrypt/`, BSD licensed, version in `UPSTREAM`), with its x86-64 assembly: unlocking takes about 0.4 s against 0.9 s for the BusyBox applet, with the same 256 MiB. SHA-512 is a small built-in implementation.

`test.sh` builds a scratch ext4 image with `-O encrypt` and checks both tools against each other: directories made by BusyBox opened by `fskey` and the other way round, wrong passphrase, `passwd` both ways, open files at `lock`, error cases. Needs root, a loop device and `busybox` with `fscrypt_key`.

## Kernel and filesystem requirements

- `CONFIG_FS_ENCRYPTION=y`, with the AES-XTS and AES-CTS crypto available (built in on most kernels).
- ext4 with the `encrypt` feature: `tune2fs -O encrypt /dev/sdXN` (works on a mounted filesystem). **It cannot be removed afterwards.** GRUB 2.04 and later can still boot from it (it only refuses to read encrypted files); GRUB 2.02 cannot.
- F2FS with `-O encrypt` works the same way (not tested here).

## Limitations

- Like any fscrypt directory: file sizes, dates, permissions and the number of files are not hidden, and there is no integrity check.
- Once unlocked, the files are readable by anyone with Unix permissions on them: the key is for the whole system, like a mounted eCryptfs or LUKS volume.
- v2 policies only, one key file per directory, passphrase only (no TPM, no PAM login protector).

## License

GPLv2, like BusyBox (see `LICENSE`). `standalone/yescrypt/` keeps its own BSD license headers. Not part of, nor endorsed by, the BusyBox project.

Used in the Tinies, small Linux systems: https://www.bollati.info/tinies/

Bug reports: https://github.com/maxlivi/busybox-fscrypt-key/issues
