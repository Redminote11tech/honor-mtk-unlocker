# Honor MTK Unlocker

Open your **Honor MediaTek** device's bootloader. Fully supported on:
- **Honor 90 Lite** (`CRT-NX1` / `CRT-N31` / `HNCRT-M2`, Dimensity 6020 / MT6833) - MagicOS 7.1 & MagicOS 9 *(live-verified)*
- **Honor 600 Lite** (`LNA-NX1` / `HNLNA-M1`, Dimensity 7100 Elite / MT6858) - MagicOS 10 & MagicOS 11 *(live-verified, uses automatic UFS write-protect inactive-slot bypass)*
- **Honor 400 Lite** (`ABR-NX1` / `ABR-N31` / `HNABR-M`, Dimensity 7025 Ultra / MT6855) - MagicOS 11 *(live-verified, uses automatic UFS write-protect inactive-slot bypass)*
- **Honor X5c Plus** (`NLA-LX2P` / `HNNLA-M`, Helio G81 / MT6768/MT6769) - MagicOS 9 *(signature & preloader verified, no `v-cert-enhance`, pending live device test)*
- **Honor X6c** (`NIC-LX2` / `NIC-L52` / `HNNIC-M1`, Helio G81 Ultra / MT6768/MT6769) - MagicOS 9 *(signature & preloader verified, no `v-cert-enhance`, pending live device test)*
- **Honor Magic8 Pro Air** (`LDY-AN00` / `HNLDY-M`, MT6993) - MagicOS 10

*(Note: **Honor X6b (`JDY-LX2`)** is **not supported** because its preloader ships MediaTek's `v-cert-enhance` `secure_lib` patch, which rejects the `cert2` override and causes a bootloop.)*

Every other Honor MediaTek device can produce a read-only support pack so new
firmware can be added.

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Build](https://img.shields.io/badge/build-auto-blueviolet)](https://github.com/Redminote11tech/honor-mtk-unlocker/actions)

Snapdragon and other non-MediaTek devices are rejected. This tool targets
MediaTek bootloaders only.

## How the unlock works

The unlock is **LK-only**. The tool patches the LK (little kernel bootloader)
partition on both slots. The patch changes the cached fb unlockstate so the
fastboot gate reports the FB LockState as UNLOCKED.

When the LK container is signed (cert1/cert2), the tool also **re-signs
cert2** after patching, so the patched LK passes preloader verification even
when seccfg is locked. This re-sign is byte-identical to the pwnage24mtk /
upstream liblk override, and we verify it against the real firmware dumps.

The same method is used by the LDY-AN00 (Magic8 Pro Air, MT6993) unlock
project: temporary root, patch the LK container, write both slots, readback
verify. No other partition is written.

The LK patch is a research modification. It changes reporting on the device.
It does not change the persistent OEM/TEE unlock record (USER LockState stays
LOCKED).

## What the tool does

A guided wizard:

1. Welcome screen with a loading animation.
2. Verifies the output folder, creates it in your home when missing.
3. Verifies your phone is connected and is a supported Honor MTK model.
4. Checks if the bootloader is already unlocked. If yes, you are done.
5. Checks for temporary root, and starts it via DFRoot when missing.
6. Installs DFRoot when needed, launches it, waits for you to tap "Launch root".
7. Verifies uid 0, dumps both LK slots, and parses them.
8. Patches the LK, verifies the patch bytes, and asks for final confirmation
   with a 5 second delay.
9. Writes both LK slots and verifies the written bytes by readback.
10. Tells you to reboot. Unlock takes effect after reboot.

## Supporting a new Honor MTK device (pull request)

Not supported yet? The tool can make a support pack for you:

1. Connect the device with USB debugging enabled.
2. Tap **Create support pack (PR)**.
3. The tool attempts temporary root, then dumps both LK slots, `preloader`
   (best-effort, so reviewers can verify `cert2` override support), and device
   identity (model, build, SoC, kernel).
4. It writes `support-pack-<serial>/` **and automatically zips it** into
   `support-pack-<model>-<serial>.zip` containing `lk_a.bin`, `lk_b.bin`,
   `preloader.bin` (from by-name or eMMC/UFS boot LUNs), `manifest.json`, and
   `PR_TEMPLATE.md`.

Open a GitHub issue and attach the `.zip` (do not commit raw binary dumps to
git). No GitHub account? Send the `.zip` directly to **Discord (`@jadeaoi`)**
or **Telegram (`@RedmiNote11HypeTech`)**. A contributor can then verify
`preloader` + LK and add a fingerprint to `core/src/lk.rs` (`all_recipes`) with
a unit test. Unknown firmware is never guessed; it is refused until a
fingerprint exists.

## Quick start on Linux

### CachyOS / Arch package

```bash
git clone https://github.com/Redminote11tech/honor-mtk-unlocker.git
cd honor-mtk-unlocker/packaging/cachyos
./make-src.sh
makepkg -si
```

Or install a release package with pacman:

```bash
sudo pacman -U honor-mtk-unlocker-0.1.12-1-x86_64.pkg.tar.zst
```

Launch "Honor MTK Unlocker" from your application menu.

### Build from source

Requirements: Rust (stable).

```bash
cd gui
cargo build --release
./target/release/honor-mtk-unlocker
```

### Headless CLI

```bash
cd core
cargo build --release
./target/release/honor_mtk_unlocker check
./target/release/honor_mtk_unlocker root ./vendor/DFRoot.apk
./target/release/honor_mtk_unlocker unlock --out ./backup --danger-do-it --apk ./vendor/DFRoot.apk
./target/release/honor_mtk_unlocker support-pack --out ./support --apk ./vendor/DFRoot.apk
```

### Windows

Requirements: Rust (stable).

```powershell
cd gui
cargo build --release
.\target\release\honor-mtk-unlocker.exe
```

You can also cross-compile the Windows `.exe` and zip directly from Linux using `./scripts/build-windows.sh` (requires `zig` or `mingw-w64-gcc` + `rustup target add x86_64-pc-windows-gnu`).

The Windows release zip bundles the single standalone `honor-mtk-unlocker.exe`, `DFRoot.apk`, and Google's official `adb.exe` + `AdbWinApi.dll` + `AdbWinUsbApi.dll` so it works out of the box with zero extra DLLs or sidecar processes.

If building from source without `adb` on `PATH`, run
`honor_mtk_unlocker.exe fetch-adb` once, or click **Get adb** in the app, to
download the official platform-tools next to the tool. The tool always checks
its own directory before falling back to `PATH`.

## Supported firmware

| Device / Build | LK patch site | Original bytes | Replacement |
|---|---|---|---|
| Honor 90 Lite — MagicOS 7.1 (`C431E2R2P2`, Dimensity 6020 / MT6833) | `0x403c4` | `ff f7 b2 ff` | `01 20 00 bf` |
| Honor 90 Lite — MagicOS 9 (`C431E9R2P3`, Dimensity 6020 / MT6833) | `0x4acc0` | `05 46 40 b3` | `01 25 00 bf` |
| Honor 600 Lite — MagicOS 10/11 (`LNA-NX1` / `HNLNA-M1`, Dimensity 7100 Elite / MT6858, AArch64, live-verified) | `0x14398` | `bb ff ff 97` | `20 00 80 52` |
| Honor 400 Lite — MagicOS 11 (`ABR-NX1` / `HNABR-M`, Dimensity 7025 Ultra / MT6855, AArch64, live-verified) | `0x134a8` | `ba ff ff 97` | `20 00 80 52` |
| Honor X5c Plus — MagicOS 9 (`NLA-LX2P`, `9.0.0.294(C185E7R103P1)`, Helio G81 / MT6768/MT6769, preloader verified, pending live test) | `0x4c874` | `05 46 40 b3` | `01 25 00 bf` |
| Honor X6c — MagicOS 9 (`NIC-LX2` / `NIC-L52`, `9.0.0.248(C185E4R103P2)`, Helio G81 Ultra / MT6768/MT6769, preloader verified, pending live test) | `0x4c86c` | `05 46 40 b3` | `01 25 00 bf` |
| Magic8 Pro Air — MagicOS 10 (`LDY-AN00`, MT6993) | `0x156a4` (8 sites) | `b8 ff ff 97` | `20 00 80 52` |

The MagicOS 7.1, 9, and Honor X6b MagicOS 10 patches are single-site Thumb-2
patches that force the cached FB unlockstate (`+0x104`) to `1` and re-sign
`cert2`. The Magic8 Pro Air (`LDY-AN00`) recipe uses eight AArch64 instruction
patches plus the CERT2 hash-override bypass so the patched container still
verifies against `BL2_EXT`. It is validated against the pinned stock and
patched container hashes from the upstream `honor-ldy-an00-lk-unlock` project.

Matching is content based. The tool scans the LK payload for known signatures,
so builds that share the same init code are handled automatically. Unknown
builds are refused, never guessed.

## FAQ

### Does this wipe userdata?

**No.** The tool only patches `lk_a`/`lk_b` and never runs a factory-resetting
official unlock. On UFS write-protected devices (such as Honor 600 Lite /
MT6858), the tool patches the writable inactive slot, verifies AIDL
`IBootControl` with 5 read-only probes before switching slots, and gives you
the exact Fastboot commands to flash the main slot and switch straight back
without booting Android on the other slot, keeping userdata intact.

### Can I flash the patched LK via `fastboot`?

**No, not while the bootloader is still locked.** On a locked Honor device,
`fastboot flash lk_a` / `lk_b` is rejected by the locked fastboot gate itself.
That is why this tool uses temporary root (`DFRoot`) over ADB to write the
patched + re-signed LK directly to `/dev/block/by-name/lk_a` and `lk_b` from
Android (alternatively, an MTK DA/BROM tool can flash it if a working DA is
available). Once the patched LK is written and you reboot, fastboot reports
`FB LockState: UNLOCKED` and allows flashing.

## Safety

- Beta software. The patch may be wrong.
- The tool writes backups before every write. Keep them.
- Do not relock while a patched LK is installed.
- Do not run OTA updates while unlocked. OTA can overwrite the LK.
- There is no confirmed rescue path on some builds. A failed LK write can brick
  the device.

## Repository layout

```
core/       Rust core library + headless CLI: parsing, patching, adb, unlock, tests
gui/        Single-binary cross-platform Rust + egui desktop app (Linux & Windows)
scripts/    Local Windows cross-compile script (build-windows.sh)
packaging/  CachyOS / Arch PKGBUILD
vendor/     DFRoot.apk (third party, see below)
```

## Third party

- DFRoot.apk (vendor/) is the DirtyFrag exploit app for temporary root. It is
  not authored by this project. See the DFRoot project for its license.
- Firmware dumps in tests are used only to verify parsing and patching formats.

## Testing

```bash
cd core
cargo test
```

The test suite includes a fake adb device and real firmware dumps. It verifies
that patching reproduces the proven patched images byte for byte.

## License

GPL-3.0-or-later. See LICENSE.
