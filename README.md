# Unlock SM-S918B (Galaxy S23 Ultra / dm3q) with CVE-2026-25302, CXGA UEFI and toolsfv

Credit for the original toolsfv method and the public analysis of CVE-2026-25302 goes to `@rabaimor` and `keyarr` ([keyarr/oems24-audit](https://github.com/keyarr/oems24-audit)). This repository covers the SM-S918B port of the same idea.

Status: unlocked on 2026-12-30 on one SM-S918B. The phone started on stock `S918BXXSAFZF5` (Android 16, One UI 8.5) and now boots `S918BXXS8DYI3` (DYI3). After unlock: `ro.boot.flash.locked=0`, `ro.boot.vbmeta.device_state=unlocked`, `ro.boot.verifiedbootstate=orange`, `ro.boot.ulcnt=3`. Full console run: [LOG.txt](LOG.txt).

The locked phone must already have root before you start. No root exploit or root payload is included in this repo.

## The problem

One UI 8 and 8.5 removed the normal OEM unlock path on the Galaxy S23 Ultra. On the reference `S918BXXSAFZF5` build:

- `LinuxLoader` (`FUN_000cad20`) ends in `mov w0, wzr`. The legacy OEM gate always returns 0, so the unlock UI can no longer be opened from data.
- The real unlock state in F5 depends on Engineering Mode bit 3, which comes from a signed EM token bound to the device DID and protected storage.
- `QcomBds` in F5 no longer contains `QuestLoadDebugToolsFv`, so the `toolsfv` partition is not used. The later `S918BXXSAGZL3` build also adds a non-ELF FV rejection in `FvDxe`.

The phone is already locked with root. The chain below gets a `LinuxLoader` with the legacy unlock gate running again, on a signed boot chain, without an EM token.

## Affected devices and firmware

Reference device and run:

- Model: SM-S918B (Galaxy S23 Ultra, `dm3q`, Snapdragon 8 Gen 2 / SM8550)
- Stock firmware before unlock: `S918BXXSAFZF5` (Android 16, One UI 8.5)
- Bootloader after unlock: `S918BXXS8DYI3`
- Root before unlock: working root, `su -c id` returns `uid=0`
- Locked state before unlock: `flash.locked=1`, `vbmeta.device_state=locked`, `verifiedbootstate=green`

Firmware used by the chain:

| Component | Build | Role |
| --- | --- | --- |
| UEFI | `S918BXXS6CXGA` (CXGA) | Older signed UEFI. `QcomBds` still has `QuestLoadDebugToolsFv`. MBN v7, anti-rollback version 1, same Samsung certificate chain as F5. |
| LinuxLoader / ABL | `S918BXXS8DYI3` (DYI3) | Embedded in `toolsfv`. Still has the legacy OEM gate reading `persistent[0x7ffff]`. |

Scope:

- SM-S918B on the tested F5 path only. Other regions and firmware builds were not run.
- Galaxy S23 (SM-S911B), S23+ (SM-S916B), S23 FE and other models were not tested. The same idea might work on another Qualcomm model with an older signed UEFI that still has `QuestLoadDebugToolsFv`, but the GUIDs, offsets, firmware and driver would need porting.
- Regions where OEM unlock was never available in Developer options (US models and similar) are not supported.
- `S918BXXSAGZL3` was checked statically only. Its `uefi` also has ARB 1 and the same certificate chain, so a CXGA UEFI rollback is statically possible, but the downgrade was not run on AGZL3.
- Do not install OTA updates while this chain is in use. Newer builds can patch the bug or raise rollback protection.

## CVE used

The vulnerability is **CVE-2026-25302** (Qualcomm October 2026 bulletin; CWE-347, improper verification of cryptographic signature; CVSS 3.1 7.1 High).

Qualcomm's description: cryptographic issue when processing non-ELF partitions, where authentication and signature checks are bypassed, allowing unsigned or corrupted images to be mounted and processed.

In this boot path, `QcomBds` calls `QuestLoadDebugToolsFv` and `MountDesiredFVFromPartition`. The boot code reads the `toolsfv` partition and accepts an outer firmware volume that is not an ELF image as a bare FV. The checks are structural only: `_FVH` marker, header length, header checksum and `FvLength` bounds. There is no signature check on that volume.

On SM-S918B the route to the bug is:

```text
XBL Loader -> signed CXGA UEFI
  -> QcomBds QuestLoadDebugToolsFv (CVE-2026-25302)
  -> toolsfv partition -> unsigned outer FV
  -> our DXE driver -> embedded DYI3 FV -> DYI3 LinuxLoader
```

The chain uses CVE-2026-25302 and brings back the vulnerable CXGA path that F5 removed. The downgrade itself writes a Samsung-signed CXGA image whose anti-rollback value matches the phone, so no signature check is bypassed there.

## S23 versus the S24 method

The S24 Ultra method (`S928B`, `keyarr/oems24-audit`) and this S23 Ultra chain use the same CVE. Both put an unsigned FV in `toolsfv`. The S23 needs a few extra pieces:

| Step | Galaxy S24 Ultra (SM-S928B) | Galaxy S23 Ultra (SM-S918B) |
| --- | --- | --- |
| Vulnerable boot path | Stock One UI 8.5 `QcomBds` still has `QuestLoadDebugToolsFv`. | F5 `QcomBds` has no `QuestLoadDebugToolsFv`. Must first write older signed CXGA `uefi` (`S918BXXS6CXGA`, ARB 1) into the `uefi` partition. |
| `toolsfv` payload | Repacked older One UI 7 ABL outer FV. New compressed FFS GUID, same inner FV and LinuxLoader. | Custom outer FV (`c4be3b58-1c19-4881-b101-8d02fce6708b`) containing a DXE driver and an embedded DYI3 FV (`046fae99-cf2e-49ed-a6a8-a1488b7e80d3`). |
| How the loader is started | The older ABL is booted directly as the loader volume. | The stock `046fae99` FV handle already exists, and DxeCore rejects a second DevicePath with the same FV name. A DXE driver clears the stock FV name GUID, installs a new FVB/DevicePath for the embedded DYI3 FV, and lets DxeCore create FV2. |
| `uefivarstore` | Not patched by the S24 guide. | Patched: `DefaultBDSBootApp` changes from `QuestUSB` to `LinuxLoader`; if a stock dump has no `DefaultBDSBootApp`, it is inserted under the Samsung GUID in the active stores. `LoadAutoImageInPILFlag=1` is added to the active stores. |
| Loader with unlock gate | Older One UI 7 ABL (`BYH2` / `BYDA`), which still has the OEM unlock screen. | DYI3 LinuxLoader (`S918BXXS8DYI3`). F5's own LinuxLoader has the gate stubbed out; DYI3 keeps `FUN_000ca920`, which reads the last byte of `persistent` (`0x7ffff`). |
| Exposing OEM unlocking | Toggle is hidden; S24 guide brings it back with `resetprop ro.boot.other.locked 0` and `ro.oem_unlock_supported 1`, then enables it in Settings. | After the first DYI3 boot, the OEM unlocking switch is available in Developer options and is enabled there. The scripts do not write `persistent`. |
| Normal reboot path | Stock `QcomBds` goes through `toolsfv` on every boot. | CXGA `QcomBds` on a normal reboot (PON reason `0x14`) needs the `quest_param` latch. The latch sets step 5 in `Qparam` (`param+0x800000`) and `logfs:quest_param`, so `QcomBds` changes the reset reason to `0x41` and dispatches to `toolsfv`. `Kparam=DMID` and `persist.sqt.activated=true` are also required. |
| Recovery handling | No extra flag step in the S24 guide. | DYI3 sets `param[0:4]=2` (`PARAM_BOOT_RECOVERY_ENTER`). The driver clears it to 0, flushes `param` and reads it back before LinuxLoader picks the boot mode. |
| Download/Odin mode | Not changed. | Minimal `toolsfv` before unlock has no Odin app. `bash unlock.sh with-odin` restores the full DYI3 FV with Odin, Cryptest, QuestSOD and QuestUSB. |

## Chain overview

```text
prepare (stock F5, locked, root)
  uefi        <- uefi_cxga_5m.img                 (CXGA 5 MiB)
  toolsfv     <- toolsfv_unlock.bin (147 blocks)  (driver + DYI3 LinuxLoader FV)
  uefivarstore<- uefivarstore_linuxloader.img
  Kparam      <- DMID at param+0x900000
  sqt         <- persist.sqt.activated=true
  reboot          adb reboot user_quefi_quest

boot 1
  XBL -> CXGA UEFI -> QcomBds QuestLoadDebugToolsFv
      -> toolsfv outer FV -> DXE driver
      -> driver mounts embedded DYI3 FV, calls set_spare(0, 3, 0, 0xFE)
      -> DYI3 LinuxLoader starts, phone is still locked

unlock
  bash unlock.sh unlock
      writes toolsfv_unlock.bin, verifies Kparam and sqt
      writes quest_param latch into param Qparam and logfs:quest_param
      normal reboot: PON 0x14 -> QcomBds step 5 -> reset reason 0x41
      -> Dispatch -> toolsfv -> driver -> DYI3 LinuxLoader

Device Unlock Mode
  enable OEM unlocking in Developer options
  power off, hold Vol Up + Vol Down while connecting USB, confirm unlock
  DYI3 LinuxLoader calls SetUnlocked(1), wipes userdata, reboots to recovery

boot after wipe
  DYI3 sets param[0:4]=2; driver writes 0, flushes and reads back
  Android boots on DYI3 with flash.locked=0
```

`unlock.sh unlock` is the last required script step. There is no `finish` step: after the wipe, the driver handles `param[0:4]` itself on the next boot.

## Repository layout

| File | Purpose |
| --- | --- |
| `build.py` | Builds all four images from official Samsung BL packages, the stock `uefivarstore.img` and the driver sources. Writes `out/SHA256SUMS`. |
| `src/unlock_helper.c` | Minimal DXE driver for the LinuxLoader-only DYI3 FV. |
| `src/unlock_helper_full.c` | DXE driver for the full DYI3 FV including Odin and other apps. |
| `unlock.py` | Cross-platform device writer for macOS, Linux and Windows (`prepare`, `unlock`, `without-odin`, `with-odin`). |
| `unlock.sh` | macOS/Linux wrapper for `unlock.py`. |
| `LOG.txt` | Console log of the reference successful run on SM-S918B. |
| `inputs/` | Put the two official BL packages and a stock `uefivarstore.img` dump here. |

Driver details:

- Finds the outer tools FV (`c4be3b58`) through its FVB handle and gets its RAM base with `GetPhysicalAddress`.
- The embedded DYI3 FV starts at `outer_base + 0x10000`. Minimal FV length is `0x1e0000`; full FV length is `0x3b7000` with block size `0x1000`.
- Zeroes the `FvNameGuid` in the DevicePath of existing `046fae99` FV2 handles, then installs its own FVB protocol and DevicePath for the DYI3 FV.
- Calls `set_spare(0, 3, 0, 0xFE)` to clear the PMIC PON soft-spare reset reason. It never sets reset reason `0x14`.
- Reads `param[0:4]` (`bootingNow`). If it equals 2, writes 0, flushes `param` and reads it back before the boot mode decision. It also locates `param` through a raw GPT fallback when the PartitionDxe child handle is absent.
- Keeps an 8-record diagnostic ring in the unused `param` sector at offset `0x400000` (block 1024), magic `RLOP`, version 1. Unknown non-zero data in that sector is left untouched.

## Generated files

The reference build (macOS, Apple clang 21, Homebrew LLD 23) produced:

| File | Size | Blocks | SHA-256 |
| --- | ---: | ---: | --- |
| `uefi_cxga_5m.img` | 5,242,880 | 1280 x 4096 | `9f6c67fc14e2843a19bee9e46d8a2ec6e0414e871c369c16f18249a7e3b6394b` |
| `uefivarstore_linuxloader.img` | 524,288 | 128 x 4096 | `10225d48e0c236d275cf709c4b77cee90d7323f130caeea3c1636a7d304e1677` |
| `toolsfv_unlock.bin` | 602,112 | 147 x 4096 | `8126b0272155e1dfce3adf27ea2da0cb1a9fd7da9fe585f4211222f3abc894e4` |
| `toolsfv_unlock_full.bin` | 831,488 | 203 x 4096 | `aef3ee9c84a6ff6d17117c8ab926847dd7a9e2cafa4518b56beff9f907c2e0af` |

Only the first 147 or 203 blocks of `toolsfv` are written. The rest of the 2 MiB partition is preserved.

`toolsfv_unlock.bin` contains the minimal DYI3 FV (`0x1e0000`) with LinuxLoader only. `toolsfv_unlock_full.bin` contains the full DYI3 FV (`0x3b7000`) with LinuxLoader, Odin, Cryptest, QuestSOD and QuestUSB.

Driver and toolsfv hashes depend on the clang/lld version, and `uefivarstore_linuxloader.img` depends on the input `uefivarstore.img`. `build.py` writes `out/SHA256SUMS`; `unlock.py` accepts either the reference hashes above or the local hashes from that build. `uefi_cxga_5m.img` must match its fixed hash.

Inputs checked by `build.py`:

| Input | SHA-256 |
| --- | --- |
| CXGA `uefi.elf` from official `BL_S918BXXS6CXGA_*.tar.md5` | `266d11183c69ba58303330b05bcab7938ec4fb6adb54ff3b1e39a1012d1d5d6e` |
| DYI3 `abl.elf` from official `BL_S918BXXS8DYI3_*.tar.md5` | `fd41929a6db6fc890d5b0d72fd76ec346a907d2f64a70db42b0e9b905119e6c9` |
| Stock F5 `uefivarstore.img` dump, 512 KiB | `b3c434fb5470fe13811317eca3b961d3f30d04b12cf57f8d50964a85e7cf96df` |

Other stock F5 `uefivarstore.img` dumps may have a different SHA-256 because of CSC/region or device state. On a mismatch `build.py` prints a warning and asks to press Enter. If the dump has no `DefaultBDSBootApp`, `build.py` prints a warning, asks for confirmation, inserts `DefaultBDSBootApp=LinuxLoader` into the active VAR2 stores and skips empty stores.

This repo has sources and scripts only. Prebuilt images are generated locally by `build.py`.

## What you need

Computer:

- Python 3.10+
- `adb` in `PATH`
- `lz4` CLI, or the Python `lz4` package (`pip install lz4`)
- LLVM `clang` with the `aarch64-pc-win32-coff` target
- LLVM `lld-link`
- `bash` is optional; it is only needed for the macOS/Linux `unlock.sh` wrapper

On Windows, use LLVM `clang` and `lld-link`. Do not use `clang-cl` from Visual Studio. If `lz4` CLI is missing, run `pip install lz4`.

Files in `inputs/`:

- `BL_S918BXXS6CXGA_...tar.md5` (official CXGA BL package)
- `BL_S918BXXS8DYI3_...tar.md5` (official DYI3 BL package)
- `uefivarstore.img` (stock F5 dump, 512 KiB, hash above)

If the files are elsewhere, pass their paths with environment variables:

```bash
CXGA_BL_TAR=/path/BL_S918BXXS6CXGA_...tar.md5 \
DYI3_BL_TAR=/path/BL_S918BXXS8DYI3_...tar.md5 \
UEFIVARSTORE=/path/uefivarstore.img \
python3 build.py
```

If `uefivarstore.img` is missing, dump it from the phone with root:

```bash
adb exec-out "su -c 'dd if=/dev/block/by-name/uefivarstore bs=4096 count=128 2>/dev/null'" > inputs/uefivarstore.img
shasum -a 256 inputs/uefivarstore.img
```

## Build

```bash
cd oem_unlock_s23
python3 build.py
```

On Windows:

```powershell
python build.py
```

(or `py build.py` if `python` is not in `PATH`). `build.py` writes the four files and `out/SHA256SUMS`.

## Phone check

The phone must be:

- SM-S918B
- on `S918BXXSAFZF5`
- Android booted
- battery above 50%
- `flash.locked=1`
- `vbmeta.device_state=locked`
- USB debugging enabled
- root working (`su -c id` returns `uid=0`)

Check:

```bash
adb devices
adb shell "su -c 'id'"
adb shell getprop ro.boot.bootloader
adb shell getprop ro.boot.flash.locked
adb shell getprop ro.boot.vbmeta.device_state
adb shell getprop ro.boot.verifiedbootstate
```

`su -c 'id'` must print `uid=0`.

## Unlock procedure

Commands below use `bash unlock.sh`, which runs `unlock.py` on macOS and Linux. On Windows run `python unlock.py <command>` or `py unlock.py <command>`. On macOS/Linux `python3 unlock.py <command>` works too.

Step 1. Stock F5 with root and USB connected:

```bash
bash unlock.sh prepare
```

The script backs up partitions to `backup/`, writes CXGA UEFI, `toolsfv_unlock.bin` with the driver, and the patched `uefivarstore`. It sets `Kparam=DMID`, sets `persist.sqt.activated=true`, verifies readback and reboots with:

```bash
adb reboot user_quefi_quest
```

Step 2. Android booted with DYI3, still locked:

```bash
bash unlock.sh unlock
```

The script writes `toolsfv_unlock.bin` (without Odin), checks `Kparam=DMID` and `persist.sqt.activated=true`, installs the `quest_param` latch in `param` and `logfs`, verifies readback and reboots.

Step 3. After Android boots, open Settings -> Developer options and enable OEM unlocking. Then enter Device Unlock Mode: power off, hold Vol Up + Vol Down while connecting USB, and confirm the unlock on screen.

Step 4. Done. The phone reboots into recovery for the wipe. On the next boot the driver clears `param[0:4]`, and Android starts unlocked on DYI3. No other script step is needed.

## Switch toolsfv

Without Odin:

```bash
bash unlock.sh without-odin
```

Back to full toolsfv with Odin (requires root and `param[0:4]=0`):

```bash
bash unlock.sh with-odin
```

## Recovery flag

At boot the driver reads `param[0:4]` (`bootingNow`). If it is 2 (`PARAM_BOOT_RECOVERY_ENTER`), the driver writes 0, flushes the partition and reads it back. This happens before DYI3 LinuxLoader picks the boot mode, so the phone boots Android instead of recovery.

The driver keeps a small diagnostic log in `param` at offset `0x400000` (block 1024). It is zero on stock firmware and is not used by the bootloader.

If the phone still lands in recovery, first boot it back into Android:

1. Enter Download mode (Vol Up + Vol Down while plugging in USB).
2. Press Power. The phone shows the barcode screen.
3. Press Vol Up (!). The phone reboots into Android.

Then, from Android with root, clear the flag and reboot:

```bash
adb shell "su -c 'printf \"\\0\\0\\0\\0\" | dd of=/dev/block/by-name/param bs=4 count=1 conv=fsync'"
adb shell "su -c 'sync'"
adb shell "su -c 'dd if=/dev/block/by-name/param bs=4 count=1 2>/dev/null | od -An -tu4'"
adb reboot
```

`od` must print 0. On an unlocked phone, once the flag is 0, `bash unlock.sh with-odin` installs full toolsfv with Odin.

## Risks and recovery

- Unlocking wipes all user data. Back it up first.
- The unlock itself does not trip Knox. Flashing unsigned software on the unlocked phone trips the Knox/warranty fuse.
- Never flash stock F5 BL, or stock `uefi`, `abl`, `toolsfv`, `uefivarstore`, `persistent`, `param`, `logfs` while using this chain. The BL package overwrites `xbl`, `xbl_config`, `abl` and `uefi`. Do not install OTA updates. You will lose the chain and may lock or brick the phone.
- Wrong images in `uefi` or `toolsfv` can leave the phone with no Android and no Download mode. Keep the `backup/` partition dumps and a copy of the stock firmware.
- The minimal `toolsfv` before unlock has no Odin app. If Download mode is selected with the minimal image, the phone can fall back to Android; the full `toolsfv_unlock_full.bin` restores Download/Odin mode after unlock.
- If a phone still lands in recovery, use the barcode-screen exit above and clear the flag. If it does not recover, only Samsung service can help.

## Verification

- Reference console log: [LOG.txt](LOG.txt). Device serial and local temp path are redacted.
- `build.py` verifies BL input hashes, structure of the varstore, output structure and reference hashes, and records local hashes in `out/SHA256SUMS`. A different stock F5 `uefivarstore.img` produces a warning and a confirmation prompt.
- The reference build was reproduced from a clean zip with only the official BL packages and the stock `uefivarstore.img` as inputs.
- Live chain result: bootloader switched from F5 to DYI3 while locked, unlock completed, `flash.locked=0`, `vbmeta.device_state=unlocked`, `verifiedbootstate=orange`, and Android booted after the wipe without a `finish` step.
- Windows 11 ARM64 build: `python build.py` with Python 3.12, LLVM 23.1.7 and lz4 4.4.5 produced all four images. Driver hashes differed from the macOS reference build and matched `out/SHA256SUMS`.

## Credits

- `@rabaimor`: S24 Ultra toolsfv unlock discovery.
- `keyarr` ([keyarr/oems24-audit](https://github.com/keyarr/oems24-audit)): S24 audit, CVE-2026-25302 analysis and the reference style for this write-up.
- `Notawhoree`: S23 Ultra chain adaptation, driver, build and live testing.
