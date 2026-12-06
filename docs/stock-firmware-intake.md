# Stock firmware intake — 2026-12-06

## Scope and handling

The user authorized read-only analysis of their stock firmware images in Google Drive. No Drive files or permissions were modified, and no device was flashed. Raw firmware belongs in ignored local storage, not Git. Personal-data partitions are outside scope.

## Discovered files

Sizes from Drive metadata match the partition sizes previously extracted by the user from their raw eMMC backup.

| File | Bytes | MiB | Downloaded and inspected locally |
| --- | ---: | ---: | --- |
| system.img | 1610612736 | 1536 | No: connector download limit |
| vendor.img | 335544320 | 320 | No: connector download limit |
| odm.img | 134217728 | 128 | No: connector download limit |
| product.img | 134217728 | 128 | No: connector download limit |
| boot.img | 16777216 | 16 | Yes |
| dtbo.img | 8388608 | 8 | Yes |
| recovery.img | 25165824 | 24 | Yes |
| vbmeta.img | 2097152 | 2 | Yes |
| bootloader.img | 4194304 | 4 | No |
| logo.img | 8388608 | 8 | No |

The current Drive download tool accepts individual files only up to 104857600 bytes. An initial suggested workaround was to compress/split into 90 MiB parts. The user subsequently requested GitHub Actions instead: see `github-actions-intake.fa.md` for private service-account access and a read-only runner workflow. Large image contents have not yet been analyzed; that requires successful private runner authentication and download.

## Verified local image hashes

MD5 values below were calculated locally and match Drive metadata. SHA-256 values are local measurements.

| File | MD5 | SHA-256 |
| --- | --- | --- |
| boot.img | 4f2fd038869da8005d0869c9388a2aac | 90e23cfff387d53c78fde95276c24d87a0b6baef3de97cc2241ca37336c13a47 |
| dtbo.img | 40e234792c60859200f85ac1b3e72c6e | 7af6b84add6c287ae86e371a58a91c72a7f77f1fe6690e25f472dd59e19679df |
| recovery.img | c7578649bed1ff44f7111e25ff54358d | 09778ec38dd8ec77020b85abce0c41544f9cd6e2789dad43392debbf3dbc1f46 |
| vbmeta.img | b2d1236c286a3c0704224fe4105eca49 | 5647f05ec18958947d32874eeb788fa396a05d0bab7c1b71f112ceb7e9b31eee |

A fresh read of `amirmasoud15/2`, ref `22`, `boot.img` produced the same MD5 as the Drive boot image. MD5 here is a consistency check, not an authenticity guarantee.

## Boot and recovery findings

- Android boot-image header version 1; page size 2048 bytes.
- Header Android version: 9.0.0. Header patch field: 2018-08; not proof of actual patch coverage.
- Kernel payload size: 9880968 bytes; legacy U-Boot uImage wrapping an ARM zImage.
- Kernel banner: `4.9.113-g209e59b9-dirty`, build #10, dated 2025-09-25.
- Boot and recovery `init` executables identify as ELF32, machine ARM (40).
- Boot command line requests SELinux permissive mode and userdebug.
- Both images contain the same three multi-DTB identifiers: `gxlx/p271/2g`, `gxlx2/p291/1g`, `gxlx2/p291/2g`. Runtime board selection and RAM size remain unverified.
- Recovery fstab describes system/vendor/odm/product as ext4. The actual four filesystem images still need inspection.
- `dtbo.img` begins with the Android DT table magic; overlays have not yet been fully decoded.
- `vbmeta.img` is entirely zero-filled. This alone does **not** establish that Verified Boot or secure boot is disabled elsewhere.

## Recovery property evidence (not live system measurements)

Recovery ramdisk `prop.default` contains:

- SDK 28, VNDK 28, `zygote32`, ARM ABI list `armeabi-v7a,armeabi` and no 64-bit ABI.
- Board/platform properties `p291`; FOTA platform label `S905L3`.
- `ro.treble.enabled=true` and `ro.build.system_root_image=false`.
- A Pie/Android 9 build fingerprint, but release/model branding says Android 14. These are inconsistent: the branding must not be used as proof of Android 14. System image contents must be checked independently.
- Declared security-patch strings are also not proof that the corresponding patches were applied.
- ADB-related settings request TCP port 5555, disable ADB authentication, and request root access. Effective runtime behavior is not yet tested; a custom build should revisit these defaults.

The property file also contains a vendor FOTA secret field. Its value is intentionally omitted from this report; avoid publishing raw property dumps without review.

## Remaining gates before a LineageOS port

1. Obtain the four filesystem images via size-compatible transfer parts; hash and inspect them without modifying originals.
2. Examine VINTF manifests/matrices, fstab/init, HAL/library ABIs, VNDK layout, kernel modules, firmware, SELinux policies and proprietary service dependencies.
3. Confirm live board selection, recovery path, boot verification requirements and USB flashing package format.
4. Choose stock-based customization or a LineageOS 16 port based on evidence. Independent vendor and Treble properties do not by themselves establish GSI compatibility, correct binder ABI, or complete hardware functionality.
5. Preserve the stock kernel unless a change is explicitly agreed; replacing or repacking ramdisk is a separate decision.
6. Do not claim flashability or working HDMI/audio/video/Wi-Fi/remote before actual hardware testing.
