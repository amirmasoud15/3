#!/usr/bin/env python3
"""Download immutable external module source archives with explicit diagnostics."""
import pathlib,time,urllib.request
assets={
  'https://codeload.github.com/veltlion/MT7668/tar.gz/f43a2914328c9504a9913bc549e073a14aa8d5c7':pathlib.Path('.cache/p291-clean/mt7668.tar.gz'),
  'https://codeload.github.com/feryw/mt7668-bluetooth-mod/tar.gz/0b3cfd4b7d7a39ee33b590a5d380f63924a93940':pathlib.Path('.cache/p291-clean/btmtk.tar.gz'),
}
for url,path in assets.items():
  path.parent.mkdir(parents=True, exist_ok=True)
  error=None
  for attempt in range(1,4):
    try:
      request=urllib.request.Request(url,headers={'User-Agent':'p291-clean-build/1'})
      with urllib.request.urlopen(request,timeout=60) as response:
        if response.status != 200: raise RuntimeError(f'HTTP {response.status}: {url}')
        data=response.read()
      if not data: raise RuntimeError(f'empty response from {url}')
      path.write_bytes(data)
      print(f'Downloaded {url} -> {path} ({len(data)} bytes)')
      error=None
      break
    except Exception as exc:
      error=exc
      print(f'Download attempt {attempt}/3 failed for {url}: {exc}')
      time.sleep(attempt)
  if error is not None: raise SystemExit(f'External source download failed: {url}: {error}')
