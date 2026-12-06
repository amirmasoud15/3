# Stock Android firmware investigation

Read-only tooling for investigating the stock Amlogic Android images and experimental LineageOS 17.1 / Android 10 preparation.

- [ابزار تک‌فایلی ساخت دامپ آزمایشی روی خود آرمبیان، بدون فلش](docs/local-emmc-dump-builder.fa.md)
- [بوت خارجی از USB، پیش‌نیازها و بررسی فقط‌خواندنی](docs/external-usb-boot.fa.md)
- [پورت اندروید ۱۰ در ۱۰ مرحله: شواهد، پیشرفت واقعی و موانع باقی‌مانده](docs/lineage17-ten-stages.fa.md)
- [راهنمای فارسی GitHub Actions و دسترسی خصوصی Drive](docs/github-actions-intake.fa.md)
- Audited stock kernel/boot invariants: `config/stock-boot-profile.json`
- Verified HAL/IR/keylayout evidence: `config/stock-hardware-profile.json`
- Android 10 port requirements and release gates: `config/lineage17-port.json`
- [Verified intake findings and remaining compatibility gates](docs/stock-firmware-intake.md)
- Workflow: `.github/workflows/stock-firmware-intake.yml`

No flashable firmware or working LineageOS build is claimed. Raw firmware, account keys and personal-data partitions must not be committed.

## Offline tests

```bash
python3 -m unittest discover -s tests -v
```
