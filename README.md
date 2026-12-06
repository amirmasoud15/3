# Stock Android firmware investigation

Read-only tooling for investigating the stock Amlogic Android images before deciding on stock-based customization or a LineageOS 16 port.

- [راهنمای فارسی GitHub Actions و دسترسی خصوصی Drive](docs/github-actions-intake.fa.md)
- [Verified intake findings and remaining compatibility gates](docs/stock-firmware-intake.md)
- Workflow: `.github/workflows/stock-firmware-intake.yml`

No flashable firmware or working LineageOS build is claimed. Raw firmware, account keys and personal-data partitions must not be committed.

## Offline tests

```bash
python3 -m unittest discover -s tests -v
```
