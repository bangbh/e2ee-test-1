#!/usr/bin/env python3
from pathlib import Path
import hashlib, json, datetime
ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'docs/audit/AUDIT_MANIFEST.generated.json'
EXCLUDE_DIRS={'.git','target','__pycache__'}
files=[]
for p in sorted(ROOT.rglob('*')):
    if not p.is_file(): continue
    rel=p.relative_to(ROOT)
    if any(part in EXCLUDE_DIRS for part in rel.parts): continue
    if rel.as_posix()=='docs/audit/AUDIT_MANIFEST.generated.json': continue
    data=p.read_bytes()
    files.append({'path':rel.as_posix(),'size':len(data),'sha256':hashlib.sha256(data).hexdigest()})
obj={
  'schema':'safemeet-audit-manifest-v1',
  'source_profile':'SafeMeet Core E2EE v1.1-pre-review remediation tree',
  'generated_utc':datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00','Z'),
  'file_count':len(files),
  'notes':['Historical execution logs under docs/history/evidence are retained for traceability and are not current release evidence.','Current release evidence must be regenerated from the exact source tree.','The sibling ../vodozemac dependency is not included in this core archive; see docs/architecture/DEPENDENCY_REPRODUCIBILITY.md.'],
  'files':files,
}
OUT.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
print(OUT, len(files))
