"""Secondary scanner process entrypoint. Same host, not an adversarial sandbox."""
import sys,json,base64
from pathlib import Path
from dataclasses import asdict
sys.path.insert(0,str(Path(__file__).resolve().parent))
import localized as l
try:
 import resource
 resource.setrlimit(resource.RLIMIT_CPU,(2,2))
 resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,768*1024*1024))
except ImportError:pass
x=json.loads(sys.stdin.read(2*l.h.B.bytes));raw=base64.b64decode(x['raw'],validate=True);lim=l.Limits(**x['limits'])
a,b,n=l.secondary(x['name'],raw,x['records'],lim)
print(json.dumps({'observation':asdict(a),'bytes':b,'count':n},separators=(',',':')))
