"""Bounded public-emulator-only diagnostics for Actions environments without log retrieval."""
from pathlib import Path
print('::notice title=KVM device::exists='+str(Path('/dev/kvm').exists()))
logs=[Path('.cache/orbit-ui.log'),*sorted(Path('.cache').glob('emulator-*.log')),*sorted(Path('release-orbit').glob('UI-*.txt'))]
for path in logs:
    if not path.exists():continue
    text=path.read_text(errors='replace')[-6000:]
    for offset in range(0,len(text),2500):
        value=text[offset:offset+2500].replace('%','%25').replace('\r','%0D').replace('\n','%0A')
        print('::notice title=Orbit diagnostic '+path.name+'::'+value)
