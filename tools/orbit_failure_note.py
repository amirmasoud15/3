"""Bounded public-emulator-only diagnostics for Actions environments without log retrieval."""
from pathlib import Path
import re
print('::notice title=KVM device::exists='+str(Path('/dev/kvm').exists()))
logs=[Path('.cache/orbit-ui.log'),*sorted(Path('.cache').glob('emulator-*.log')),*sorted(Path('release-orbit').glob('UI-*.txt'))]
for path in logs:
    if not path.exists():continue
    full=path.read_text(errors='replace')
    failure=re.search(r'ORBIT_UI_FAIL[^\r\n]+',full)
    if failure:print('::error title=UI assertion::'+failure[0].replace('%','%25'))
    screenshot=re.search(r'ORBIT_SCREENSHOT:([A-Za-z0-9+/=]+)',full)
    if screenshot:
        encoded=screenshot[1]
        for start in range(0,len(encoded),2400):print('::notice title=Orbit screenshot '+str(start//2400)+'::'+encoded[start:start+2400])
    text=re.sub(r'ORBIT_SCREENSHOT:[A-Za-z0-9+/=]+','[screenshot extracted]',full)[-6000:]
    for offset in range(0,len(text),2500):
        value=text[offset:offset+2500].replace('%','%25').replace('\r','%0D').replace('\n','%0A')
        print('::notice title=Orbit diagnostic '+path.name+'::'+value)
