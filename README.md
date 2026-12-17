# a32-rom-fixes

Tools and notes for fixing common problems with custom ROMs on the Samsung Galaxy A32 4G (`a32`, MediaTek Helio G80).
So far they cover the unofficial LineageOS builds:
turning encryption back on, making SELinux enforcing, and fixing two bugs that showed up along the way.

Tested on one phone: an SM-A325M on `lineage-24.0-20261013-UNOFFICIAL-a32`.

The ROM is [LineageOS 24.0 for Galaxy A32 4G](https://xdaforums.com/t/rom-17-unofficial-lineageos-24-0-for-galaxy-a32-4g.4804886/)
by _Vigus_. This repo isn't affiliated with it: report problems caused by these patches here, not in that thread.

**Every ROM update removes these fixes. Reapply them before the first boot after flashing.**

## What gets fixed

| Fix | Symptom | Cause | Change |
|---|---|---|---|
| `encryption` | Anyone with TWRP can read all user data | The ROM ships with the encrypted `userdata` line commented out | Swap the two lines in both `/vendor/etc/fstab.mt676*` files |
| `labels` + `policy` + `enforcing` | The ROM runs permissive; forcing enforcing crashes `system_server` | Unlabelled LiveDisplay and touch HALs, an unregistered Samsung service, missing rules | Label them, add `sepolicy/a32-fixes.cil`, drop `androidboot.selinux=permissive` |
| `radio` | No network, baseband or IMEI once enforcing | See below | `persist.radio.multisim.config=ss` in `/vendor/build.prop` |
| `ipv6` | On some Wi-Fi, downloads hang but browsing works | See below | Ignore router-announced IPv6 prefixes on `wlan0` |

### Radio
The ROM defaults to two SIMs (`dsds`). At boot, `secril_config_svc` corrects that on single-SIM phones, but the
policy doesn't let it set `radio_control_prop`, and a `dontaudit` rule hides the denial. `com.android.phone` then waits
for a `slot2` radio that doesn't exist, gets killed for not responding, and restarts forever. Nothing is lost from
`nvdata` or `efs`.

**On a dual-SIM phone, don't use this fix as it is.** Remove `fix_radio` from `STAGES` and allow
`secril_config_svc` to set the property instead. That alternative is untested.

This is **not** the older A32 fault where the IMEI disappears after calls, usually worked around through
`/mnt/vendor/nvdata/md/NVRAM/NVD_IMEI`. If you lose the IMEI, save the logs and compare `nvdata` with a backup
before deleting anything.

### IPv6
Some routers announce the bogus prefix `::/64`. Android 17 keeps a list of "local" networks that newer apps can't reach
without permission, and it stores IPv4 addresses as `::ffff:a.b.c.d`. Those all fall inside `::/64`, so the entire IPv4
internet is blocked for apps that target Android 17 without `ACCESS_LOCAL_NETWORK`, including DownloadManager.

Trade-off: no global IPv6 on Wi-Fi, so IPv6-only Wi-Fi networks won't work. Mobile data isn't affected.

## Before you start

- Bootloader unlocked, verification disabled, TWRP installed with working root adb.
- Linux with `adb`, `python3` (3.11+), `debugfs` and `e2fsck` (e2fsprogs). `brotli` is only needed for `extract`.
- **A backup of every partition, checked by hash and stored off the phone.** `nvram`, `nvdata`, `nvcfg`, `protect1`,
  `protect2`, `efs` and `sec_efs` hold the IMEI and calibration, and can't be replaced. Never share them.
- Don't use `adb exec-out su -c dd` for backups: it can corrupt binaries. Write to a file, `adb pull` it, compare hashes.
- The right bootloader for the ROM. Its thread lists A325F: `A325FXXSCDYB2`, A325M: `A325MUBSBDYC2`, A325N: `A325NKSS9DYA1`,
  and says it won't boot on others.
- Never flash SM-A325F firmware on an SM-A325M, even though the ROM identifies itself as an A325F.

## Clean install

**This erases everything on the phone.**

1. In TWRP, sideload the ROM. Then run `adb reboot recovery`, so TWRP sees the new partitions.

2. Apply stage 1:
   ```sh
   ./a32fix.py pull 1 work && ./a32fix.py build 1 work && ./a32fix.py apply 1 work
   ```

3. Still in TWRP, remove the old encryption key and format user data. Don't leave `userdata` blank: the first boot fails
   with `init_user0_failed`.
   ```sh
   adb shell 'mount /metadata; rm -rf /metadata/vold/metadata_encryption/key; umount /metadata'
   adb shell 'umount /sdcard /data; make_f2fs -f -g android $(readlink -f /dev/block/by-name/userdata); sync'
   ```

4. Boot and finish setup. In Developer options, enable USB debugging and Rooted debugging.

5. Put TWRP back, because the ROM replaces it at boot with a recovery whose USB adb doesn't work on this phone:
   ```sh
   adb root
   adb shell setprop persist.vendor.recovery_update false
   adb push twrp.img /data/local/tmp/
   adb shell 'cd /data/local/tmp; dd if=twrp.img of=/dev/block/by-name/recovery bs=1M conv=fsync; rm twrp.img'
   adb shell sha256sum /dev/block/by-name/recovery    # must match your full-size twrp.img
   ```
   A data wipe resets that property, so repeat this step after one.

6. Compile the policy on the phone, then apply stage 2 from TWRP:
   ```sh
   ./a32fix.py policy work
   adb reboot recovery
   ./a32fix.py pull 2 work && ./a32fix.py build 2 work && ./a32fix.py apply 2 work
   adb reboot
   ```

7. Run the checks below.

## Updating and keeping data

**Untested.** The plan is the same, without step 3: flash, reboot to TWRP, apply stage 1 **before the first boot**, boot,
then stage 2. Booting an encrypted phone without stage 1 will fail or may offer to erase it. Have a backup of your files.

## Checks

```sh
./a32fix.py check
```

Then by hand, because a script can't judge these:

- **Calls:** one out and one in, to a normal number, and confirm the network is still there afterwards.
- **Download:** a file from the browser over Wi-Fi.
- **Camera** and auto-brightness.
- **Encryption before first unlock:** power off fully, turn on, don't unlock. With `adb root`, `ls /data/media/0` must
  show scrambled names.

Use a long passphrase rather than a PIN: this phone's keys are software-backed. Turn off USB debugging and Rooted debugging
when you finish.

## Undo

In TWRP, with the same `work` folder:

```sh
./a32fix.py apply 2 work --undo     # back to permissive; safe on its own
./a32fix.py apply 1 work --undo     # also turns encryption off
```

**Undoing stage 1 makes existing encrypted data unreadable to the ROM.** Only do it if you're about to format.

## If it says STOPPED

The tool checks every partition before writing, and refuses if the ROM isn't what it expects. That usually means the ROM
changed, or already includes the fix. Read the function named after the fix in `a32fix.py`. Don't remove the check.

If the policy doesn't compile, a rule in `sepolicy/a32-fixes.cil` probably now exists in the ROM, or a type was renamed.

## Known issues, not fixed here

- Fingerprint enrolment fails (`BAD_QUALITY`). Not caused by SELinux.
- Bluetooth audio: others report no sound and `android.hardware.audio.service` crashing (`length_error`, "vector") on this
  ROM build. Not checked here. LibrA says it fixes this.
- The ultra-wide camera is reported not to work in this ROM build. LibrA says it fixes this too.
- A few harmless denials remain at boot (NFC, Wi-Fi and Bluetooth version properties).

## Testing the repo

`tests/known-good.sh ROM.zip` rebuilds the patches from the stock zip and compares them with the build tested on the phone.
The `extract` command does the same for a new ROM, so you can see whether the fixes still fit before flashing.

## Credits

- **_Vigus_** for the LineageOS 24.0 port these patches apply to, and the
  [samsung-mt6768-aosp](https://github.com/samsung-mt6768-aosp) source trees.
- **AndroidHQ254**, whose LineageOS 21 trees that port is based on, and everyone else credited in the ROM thread.
- **Kikoulouche** for [LibrA](https://github.com/Kikoulouche/LibrA-a32), which got this ROM running with SELinux enforcing first.
  Its patch was a reference here. The rules in this repo were written separately from this phone's denial logs; one
  (`kernel` reading `sysfs_sensor`) is the same in both.
- The **LineageOS** project.

## Licence

GPL-2.0-only, see [LICENSE](LICENSE). It covers the contents of this repo, not the ROM, its source trees or Samsung's
proprietary files, which keep their own licences and aren't included here.
