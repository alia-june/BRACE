"""Synthetic example, no materialization, no authority."""
from pathlib import Path
import sys,json,hashlib
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'source/BBJ-H03-D12'))
import localized as l
p,h,s,d=l.p,l.h,l.s,l.d
here=Path(__file__).resolve().parent
raw=(here/'sample.brc').read_bytes(); expected=(here/'sample.sha256').read_text().split()[0]
_, payloads=h.lattice(raw,expected,'brace-example'); assert list(payloads.values())==[b'BRACE\x00\xff']
nodes=('a','b','c','d');ctx,t,rr,w,di,pr,b=p.fixture(nodes,[('a','b'),('c','d')])
parts={i:d.shard(i,i.encode()) for i in nodes}
rs={s.SLOTS[0]:s.make_carrier(s.SLOTS[0],{0:rr[0],1:rr[1],4:rr[4]}),s.SLOTS[1]:s.make_carrier(s.SLOTS[1],{2:rr[2],3:rr[3],5:rr[5]})}
ps={p.z.POLICY_RAILS[0]:s.make_carrier(p.z.POLICY_RAILS[0],pr)}
full=l.assess(ctx,ctx.catalog,b'fractured',parts,rs,ps,w,di,b)
assert full.report.structural.candidate==t and not full.authority and not full.effects
partial=l.assess(ctx,ctx.catalog,b'fractured',parts,{s.SLOTS[1]:rs[s.SLOTS[1]]},ps,w,di,b)
scopes=[k for k,v in partial.report.structural.scopes if v.status=='SCOPED_STRUCTURAL_EVIDENCE_ONLY']
assert set(scopes)=={'c','d'} and partial.report.structural.candidate is None and not partial.authority and not partial.effects
print(json.dumps({'example_bytes_hex':next(iter(payloads.values())).hex(),'full_candidate':full.report.structural.structural,'partial_scopes':scopes,'cargo':dict(partial.report.cargo),'dependency_hold':partial.report.dependency_hold,'authority':False,'effects':0},indent=2))
