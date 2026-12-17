#!/usr/bin/env python3
import hashlib,json,sys
from pathlib import Path
report=Path(sys.argv[1]); image=Path(sys.argv[2]); initial=int(sys.argv[3]); final=int(sys.argv[4])
data=json.loads(report.read_text())
data['e2fsck']={'initial_readonly_exit':initial,'final_readonly_exit':final,'final_readonly_passed':final==0,'repair_log':'e2fsck-repair.txt' if initial else None}
data['vendor_image_sha256']=hashlib.sha256(image.read_bytes()).hexdigest()
data.pop('vendor_image_sha256_before_fsck',None)
report.write_text(json.dumps(data,indent=2)+'\n')
