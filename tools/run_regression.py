"""Reproduce the five D12 partitions without mutating the source tree."""
import json,sys,subprocess,tempfile,shutil
from pathlib import Path
root=Path(__file__).resolve().parents[1];src=root/'source/BBJ-H03-D12'
expected={'1':798,'2':934,'4':1206,'8':1750,'boundary':59}
results={}
keys=sys.argv[1:] or list(expected)
if len(set(keys))!=len(keys) or any(k not in expected for k in keys):raise SystemExit("usage: run_regression.py [1 2 4 8 boundary]")
with tempfile.TemporaryDirectory(prefix='brace-r01-') as tmp:
 for key in keys:
  n=expected[key]
  dest=Path(tmp)/key;shutil.copytree(src,dest)
  cp=subprocess.run([sys.executable,'-B','hammer.py',key],cwd=dest,capture_output=True,text=True,timeout=180)
  if cp.returncode: raise SystemExit(f'{key}: exit {cp.returncode}: {cp.stderr}')
  r=json.loads(cp.stdout)
  if r['total']!=n or r['matched']!=n or r['failures']:raise SystemExit(f'{key}: unexpected outcome')
  results[key]=r
  print(f'{key}: {n}/{n}',flush=True)
print(json.dumps({'total':sum(r['total'] for r in results.values()),'matched':sum(r['matched'] for r in results.values()),'partitions':results},indent=2))
