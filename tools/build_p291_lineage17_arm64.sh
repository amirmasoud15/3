#!/usr/bin/env bash
set -Eeuo pipefail
LOG="${RUNNER_TEMP:-/tmp}/p291-kernel-build.log"
exec > >(tee -a "$LOG") 2>&1
on_error() {
  local rc=$? cmd="$BASH_COMMAND"
  trap - ERR
  { printf '## Kernel/module build failed (exit %s)\n\n```text\n' "$rc"; tail -n 40 "$LOG" || true; printf '```\n'; } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
  local detail
  detail=$(tail -n 1 "$LOG" 2>/dev/null | tr '%\r\n' '   ' || true)
  printf '::error title=Kernel/module build failed::exit %s at: %s\n' "$rc" "$cmd"
  if [[ -n "$detail" ]]; then printf '::error title=Last failing output::%s\n' "$detail"; fi
  exit "$rc"
}
trap on_error ERR
printf '## Kernel/module build started\n' >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
K="$PWD/.cache/p291-clean/src/kernel"
O="$PWD/.cache/p291-clean/out"
P="$PWD/.cache/p291-clean/src/drivers"
mkdir -p "$P"
mkdir -p "$O"
make -C "$K" O="$O" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
  LOCALVERSION= gxlx2_p291_2g_defconfig
"$K/scripts/config" --file "$O/.config" --enable 64BIT --enable MODULES --enable MODVERSIONS \
  --enable COMPAT --enable AMLOGIC_WDT --enable PSTORE --enable PSTORE_CONSOLE --enable PSTORE_RAM \
  --enable ANDROID_BINDER_IPC --disable ANDROID_BINDER_IPC_32BIT --set-str LOCALVERSION '' \
  --enable AMLOGIC_VOUT --enable AMLOGIC_VOUT_CLK_SERVE \
  --disable HARDEN_BRANCH_PREDICTOR --disable MITIGATE_SPECTRE_BRANCH_HISTORY \
  --enable USB --enable USB_STORAGE --enable SCSI --enable BLK_DEV_SD \
  --enable USB_DWC3 --enable USB_DWC3_HOST --enable USB_XHCI_HCD --enable USB_EHCI_HCD --enable USB_OHCI_HCD
make -C "$K" O="$O" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
  LOCALVERSION= olddefconfig
cp "$O/.config" .cache/p291-clean/report/kernel.config
for symbol in CONFIG_AMLOGIC_WDT CONFIG_PSTORE CONFIG_PSTORE_CONSOLE CONFIG_PSTORE_RAM \
             CONFIG_ANDROID_BINDER_IPC CONFIG_AMLOGIC_VOUT CONFIG_AMLOGIC_VOUT_CLK_SERVE \
             CONFIG_USB_STORAGE CONFIG_USB_DWC3_HOST CONFIG_USB_XHCI_HCD CONFIG_USB_EHCI_HCD CONFIG_USB_OHCI_HCD; do
  grep -qx "$symbol=y" "$O/.config" || { echo "::error::$symbol missing/not built-in"; exit 1; }
done
! grep -qx 'CONFIG_ANDROID_BINDER_IPC_32BIT=y' "$O/.config"
for symbol in CONFIG_HARDEN_BRANCH_PREDICTOR CONFIG_MITIGATE_SPECTRE_BRANCH_HISTORY; do
  ! grep -qx "$symbol=y" "$O/.config" || { echo "::error::$symbol must stay disabled with this Meson64 baseline"; exit 1; }
done
export KCFLAGS='-Wno-error -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -Werror=pointer-to-int-cast -Werror=int-to-pointer-cast -Werror=int-conversion'
make -C "$K" O="$O" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
  LOCALVERSION= -j"$JOBS" Image.gz modules
make -C "$K" O="$O" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
  LOCALVERSION= -j"$JOBS" modules_prepare

python3 tools/download_p291_external_sources.py

python3 tools/prepare_mt7668_arm64.py --archive .cache/p291-clean/mt7668.tar.gz --output "$P/wifi"
python3 tools/prepare_btmtk_arm64.py --archive .cache/p291-clean/btmtk.tar.gz --output "$P/bluetooth"
git clone --filter=blob:none --no-checkout https://github.com/khadas/android_hardware_arm_gpu.git .cache/p291-clean/src/mali-git
git -C .cache/p291-clean/src/mali-git checkout --detach be29f1f274e3798d3ab2d7c489e47f8de20e8cf3
git -C .cache/p291-clean/src/mali-git sparse-checkout init --cone
git -C .cache/p291-clean/src/mali-git sparse-checkout set mali utgard/platform
python3 tools/prepare_mali_arm64.py --source .cache/p291-clean/src/mali-git --output "$P/mali"

rm -rf .cache/p291-clean/modules
mkdir -p .cache/p291-clean/modules
set +e
trap - ERR
for pair in 'btmtk:.cache/p291-clean/src/drivers/bluetooth' \
            'mt7668:.cache/p291-clean/src/drivers/wifi' \
            'mali:.cache/p291-clean/src/drivers/mali'; do
  name=${pair%%:*}; dir=${pair#*:}
  if [ "$name" = mali ]; then
    make -C "$K" O="$O" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- M="$PWD/$dir" \
      LOCALVERSION= CONFIG_MALI400=m CONFIG_MALI450=y CONFIG_MALI400_UMP=n \
      TARGET_PLATFORM=meson_bu MALI_PLATFORM=meson_bu USING_UMP=0 USING_PROFILING=0 \
      USING_INTERNAL_PROFILING=0 USING_GPU_UTILIZATION=1 USING_DVFS=0 USING_DMA_BUF_FENCE=0 \
      MALI_UPPER_HALF_SCHEDULING=1 OS_MEMORY_KERNEL_BUFFER_SIZE_IN_MB=16 BUILD=release \
      -j"$JOBS" modules 2>&1 | tee ".cache/p291-clean/report/ext-${name}.log"
  else
    make -C "$K" O="$O" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
      LOCALVERSION= M="$PWD/$dir" -j"$JOBS" modules \
      2>&1 | tee ".cache/p291-clean/report/ext-${name}.log"
  fi
  status=${PIPESTATUS[0]}
  if [ "$status" -eq 0 ] && [ "$name" = mali ]; then
    mali_module=$(find "$PWD/$dir" -type f -name mali.ko -print -quit)
    if [ -z "$mali_module" ]; then
      ls -la "$PWD/$dir" >&2 || true
      printf '::error title=Mali module missing::Build exited successfully but find did not locate mali.ko under %s\\n' "$PWD/$dir"
      exit 1
    fi
    mkdir -p .cache/p291-clean/modules
    cp "$mali_module" .cache/p291-clean/modules/mali.ko
    test -s .cache/p291-clean/modules/mali.ko || { ls -la "$PWD/$dir" >&2; echo '::error title=Mali module copy failed::mali.ko was not copied'; exit 1; }
    echo "Located and staged Mali module: $mali_module"
  fi
  if [ "$status" -ne 0 ]; then
    printf '## External module failure: %s (exit %s)\n\n' "$name" "$status" >> "$GITHUB_STEP_SUMMARY"
    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      printf '%s\n' "$line" >> "$GITHUB_STEP_SUMMARY"
      escaped=${line//'%'/'%25'}; escaped=${escaped//$'\r'/'%0D'}; escaped=${escaped//$'\n'/'%0A'}
      printf '::error title=External module compiler output (%s)::%s\n' "$name" "$escaped"
    done < <(grep -n -E 'error:|fatal error:|No such file' .cache/p291-clean/report/ext-*.log | tail -n 20 || true)
    echo "::error title=External module build failed (${name})::exit ${status}; inspect ext-*.log compiler annotations and summary"
    exit "$status"
  fi
done
set -e
trap on_error ERR

python3 - <<'PY'
import pathlib,re
d=pathlib.Path('ports/android10-arm64/dts/gxlx2_p291_2g.arm64-draft.dts').read_text()
assert 'firmware_timeout = <0x00000006>' in d
assert 'ramoops@0x07400000' in d and 'linux,secos {' in d
out=pathlib.Path('.cache/p291-clean/out')
release=(out/'include/config/kernel.release').read_text().strip()
uts=(out/'include/generated/utsrelease.h').read_text()
m=re.search(r'#define UTS_RELEASE "([^"]+)"',uts)
if not m or m.group(1)!=release: raise SystemExit('kernel.release / UTS_RELEASE mismatch')
pathlib.Path('.cache/p291-clean/report/kernel.release').write_text(release)
print('::notice title=Unified kernel release::'+release)
PY
python3 - <<'PYDT'
import pathlib,re
src=pathlib.Path('ports/android10-arm64/dts/gxlx2_p291_2g.arm64-draft.dts').read_text()
src=re.sub(r'(linux,secos\s*\{[^}]*?status\s*=\s*)"disable"',r'\1"disabled"',src,flags=re.S)
if not re.search(r'ramoops@0x07400000\s*\{[^}]*?status\s*=\s*"okay"\s*;',src,re.S):
  raise SystemExit('ramoops@0x07400000 must explicitly be enabled in the source DTS')
if not re.search(r'watchdog@0xffd0f0d0\s*\{[^}]*?reg\s*=\s*<\s*0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s*>',src,re.S):
  raise SystemExit('watchdog must have a 64-bit address and size in reg')
if not re.search(r'linux,secos\s*\{[^}]*?status\s*=\s*"disabled"\s*;',src,re.S):
  raise SystemExit('linux,secos must be disabled')
pathlib.Path('.cache/p291-clean/gxlx2_p291_2g.dts').write_text(src)
PYDT
dtc -I dts -O dtb -o .cache/p291-clean/gxlx2_p291_2g.dtb \
  .cache/p291-clean/gxlx2_p291_2g.dts
find "$O" "$P" -type f -name '*.ko' -print0 | while IFS= read -r -d '' f; do cp "$f" ".cache/p291-clean/modules/$(basename "$f")"; done
python3 - <<'PY'
import pathlib,tarfile,json,subprocess,os
root=pathlib.Path('.cache/p291-clean/modules'); rows=sorted(root.glob('*.ko'))
names=[p.name for p in rows]
required={'mali.ko','wlan_mt76x8_sdio.ko','btmtksdio.ko'}
if not required.issubset(names): raise SystemExit('missing required modules: '+str(sorted(required-set(names))))
rel=pathlib.Path('.cache/p291-clean/report/kernel.release').read_text().strip()
bad=[]; vms={}
for p in rows:
  vm=subprocess.check_output(['modinfo','-F','vermagic',str(p)],text=True).strip(); vms[p.name]=vm
  if vm.split()[0]!=rel: bad.append({'module':p.name,'vermagic':vm})
report={'kernel_release':rel,'module_count':len(rows),'modules':vms,'mismatches':bad,
        'Module.symvers_sha256':__import__('hashlib').sha256(pathlib.Path('.cache/p291-clean/out/Module.symvers').read_bytes()).hexdigest()}
pathlib.Path('.cache/p291-clean/report/modules.json').write_text(json.dumps(report,indent=2)+'\\n')
pathlib.Path('.cache/p291-clean/report/modules.tar.gz').parent.mkdir(parents=True,exist_ok=True)
with tarfile.open('.cache/p291-clean/modules.tar.gz','w:gz') as t:
  for p in rows:t.add(p,arcname=p.name)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:
  f.write('## Same-tree kernel/module ABI\\n\\n```json\\n'+json.dumps(report,indent=2)+'\\n```\\n')
for item in bad:
  print(f"::error::vermagic mismatch: {item['module']} -> {item['vermagic']} (expected {rel})")
if bad: raise SystemExit('fresh modules do not share the exact KDIR UTS_RELEASE')
PY
cp "$O/arch/arm64/boot/Image.gz" .cache/p291-clean/Image.gz
cp "$O/Module.symvers" .cache/p291-clean/Module.symvers
