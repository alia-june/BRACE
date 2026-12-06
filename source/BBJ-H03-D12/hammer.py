"""Deterministic D12 expected-outcome tests. No production release."""
import localized as l
from dataclasses import replace
from collections import Counter
from pathlib import Path
import json,random,subprocess,sys
p,h,s,d,g=l.p,l.h,l.s,l.d,l.g
rng=random.Random(20261203);counts=Counter();errors=[];cases=0;gain=0;coarse=0;rescue=0

def check(k,v):
 counts[k]+=1
 if not v:errors.append({'case':cases,'check':k})
def distribution(rr,names,mask):return {name:s.make_carrier(name,{k:v for k,v in rr.items() if k%3!=i}) for i,name in enumerate(names) if mask&(1<<i)}
def oracle(nodes,edges,found,pol,node):
 required_nodes={node}
 for _ in nodes:required_nodes.update(a for a,b in edges if b in required_nodes)
 slots={nodes.index(i) for i in required_nodes}|{len(nodes)+i for i,(a,b) in enumerate(edges) if b in required_nodes}
 return slots<=found and {nodes.index(i) for i in required_nodes}<=pol

def coverage(rr,names,available):return {k for k in rr if any(name in available and k%3!=i for i,name in enumerate(names))}
def run(z,ctx,t,rr,pr,nodes,edges,rs,ps,original=b'fractured'):
 good={q.name for q in z.rails if q.status=='MATCH'};expected=coverage(rr,s.SLOTS,good);ep=coverage(pr,p.z.POLICY_RAILS,good)
 check('record_coverage',{k for q in z.rails if q.name in s.SLOTS for k,_ in q.values}==expected)
 check('policy_coverage',{k for q in z.rails if q.name in p.z.POLICY_RAILS for k,_ in q.values}==ep)
 check('candidate',z.report.structural.candidate==(t if len(expected)==len(rr) else None))
 check('primary_independent',z.report.primary==('LOCAL_EVIDENCE_ONLY' if original==t else 'HOLD'))
 check('denial',not z.authority and not z.effects and not z.original_released and z.execution=='DENIED' and not z.report.authority)
 check('budget',all(q.bytes_charged<=l.Limits().suffix_bytes and q.attempts<=l.Limits().candidates for q in z.rails))
 check('quarantine',all(not q.values for q in z.rails if q.status!='MATCH'))
 for node in nodes:
  scope=dict(z.report.structural.scopes).get(node)
  check('scope_oracle',scope is not None and (scope.status=='SCOPED_STRUCTURAL_EVIDENCE_ONLY')==oracle(nodes,edges,expected,ep,node))
  check('cargo_oracle',dict(z.report.cargo).get(node)==('INTACT' if original==t or nodes.index(node) in expected else 'UNKNOWN'))
 check('dependency_hold',z.report.dependency_hold==(tuple(sorted(nodes)) if original!=t and len(expected)!=len(rr) else ()))
 return sum(v.status=='SCOPED_STRUCTURAL_EVIDENCE_ONLY' for _,v in z.report.structural.scopes)

for n in (int(sys.argv[1]),) if len(sys.argv)>1 and sys.argv[1].isdigit() else ():
 nodes=tuple('n'+str(i) for i in range(n));edges=[(nodes[i],nodes[i+1]) for i in range(n-1) if rng.random()<.7]
 ctx,t,rr,w,root,pr,b=p.fixture(nodes,edges);parts={i:d.shard(i,i.encode()) for i in nodes}
 for mask in range(8):
  for pm in (0,3,7):
   cases+=1;rs=distribution(rr,s.SLOTS,mask);ps=distribution(pr,p.z.POLICY_RAILS,pm)
   if cases%2:rs={k:b'\xffbad'+v+b'{' for k,v in rs.items()}
   orig=t if cases%3==0 else b'fractured'
   z=l.assess(ctx,ctx.catalog,orig,parts,rs,ps,w,root,b);check('clean_status',z.status=='EVALUATED');run(z,ctx,t,rr,pr,nodes,edges,rs,ps,orig)
 rs=distribution(rr,s.SLOTS,7);ps=distribution(pr,p.z.POLICY_RAILS,7)
 for names in (s.SLOTS,p.z.POLICY_RAILS):
  for name in names:
   for mode in ('omit','duplicate','offset','digest','exception','status','values'):
    cases+=1
    def injected(nm,raw,recs):
     r,v=p.v.examine(nm,raw,recs)
     if nm!=name:return r,v
     if mode=='exception':raise RuntimeError('fixture')
     o=next((x for x in r.occurrences if x.status=='CONTENT_EQUIVALENT'),None)
     if mode=='status' or o is None:return replace(r,scan='HOLD'),v
     if mode=='omit':return replace(r,occurrences=tuple(x for x in r.occurrences if x!=o)),v
     if mode=='duplicate':return replace(r,occurrences=r.occurrences+(o,)),v
     if mode=='values':return r,{**v,o.slot:'false'}
     return replace(r,occurrences=tuple(replace(x,**{mode:0 if mode=='offset' else '0'*64}) if x==o else x for x in r.occurrences)),v
    z=l.assess(ctx,ctx.catalog,b'fractured',parts,rs,ps,w,root,b,first=injected)
    check('one_carrier_quarantine',z.status=='LOCALIZED_HOLD' and {q.name for q in z.rails if q.status!='MATCH'}=={name})
    count=run(z,ctx,t,rr,pr,nodes,edges,rs,ps);check('all_redundant_scopes_survive',count==n);gain+=count;rescue+=z.report.structural.candidate==t
    # D11's original coarse guard would hold on any observation mismatch; run an actual comparison for omissions.
    if mode=='omit':
     baseline=g.assess(ctx,ctx.catalog,b'fractured',parts,rs,ps,w,root,b)
     lane='structural_observations' if name in s.SLOTS else 'policy_observations';obs=getattr(baseline.structural,lane)
     raw=(rs if name in rs else ps)[name]; recs=([{'slot':i,'kind':'fragment' if i<n else 'relation','digest':g.sha(v)} for i,v in rr.items()] if name in rs else [{'slot':i,'kind':'policy','digest':g.sha(v)} for i,v in pr.items()])
     fake_obs,_=injected(name,raw,recs);fake=replace(baseline,structural=replace(baseline.structural,**{lane:tuple(fake_obs if q.name==name else q for q in obs)}))
     old=l.c.assess(ctx,ctx.catalog,b'fractured',parts,rs,ps,w,root,b,instrument=lambda *a:fake)
     check('d11_coarse_comparison',old.status=='HOLD_OBSERVATION' and not old.report.structural.scopes);coarse+=1
 # A poisoned early carrier cannot spend a healthy peer's reservation.
 for name in (s.SLOTS[0],p.z.POLICY_RAILS[0]):
  cases+=1;r2=dict(rs);p2=dict(ps);target=r2 if name in r2 else p2;target[name]+=b'{'*300
  z=l.assess(ctx,ctx.catalog,b'fractured',parts,r2,p2,w,root,b)
  check('budget_localization',z.status=='LOCALIZED_HOLD' and {q.name for q in z.rails if q.status!='MATCH'}=={name});check('budget_peer_recovery',run(z,ctx,t,rr,pr,nodes,edges,r2,p2)==n)
if len(sys.argv)>1 and sys.argv[1]=='boundary':
 # Directed disconnected graph: lost unique required relation, unaffected branch intact.
 nodes=('a','b','c','d');edges=[('a','b'),('c','d')];ctx,t,rr,w,root,pr,b=p.fixture(nodes,edges);parts={i:d.shard(i,i.encode()) for i in nodes}
 rs={s.SLOTS[0]:s.make_carrier(s.SLOTS[0],{0:rr[0],1:rr[1],4:rr[4]}),s.SLOTS[1]:s.make_carrier(s.SLOTS[1],{2:rr[2],3:rr[3],5:rr[5]})};ps={p.z.POLICY_RAILS[0]:s.make_carrier(p.z.POLICY_RAILS[0],pr)}
 def fail(name,raw,recs,lim):
  if name==s.SLOTS[0]:raise TimeoutError('fixture')
  return l.secondary(name,raw,recs,lim)
 cases+=1;z=l.assess(ctx,ctx.catalog,b'bad',parts,rs,ps,w,root,b,second=fail);check('unique_loss_localized',z.status=='LOCALIZED_HOLD' and {k for k,v in z.report.structural.scopes if v.status=='SCOPED_STRUCTURAL_EVIDENCE_ONLY'}=={'c','d'} and z.report.structural.candidate is None);check('unique_loss_cargo',dict(z.report.cargo)=={'a':'UNKNOWN','b':'UNKNOWN','c':'INTACT','d':'INTACT'} and z.report.dependency_hold==nodes)
 # Real subprocess observations; actual timeout on first carrier with a zero deadline.
 for n in (1,4,8):
  nodes=tuple('x'+str(i) for i in range(n));ctx,t,rr,w,root,pr,b=p.fixture(nodes,[]);parts={i:d.shard(i,i.encode()) for i in nodes};rs=distribution(rr,s.SLOTS,7);ps=distribution(pr,p.z.POLICY_RAILS,7)
  cases+=1;z=l.assess(ctx,ctx.catalog,t,parts,rs,ps,w,root,b,second=l.worker_scan);check('subprocess_match',z.status=='EVALUATED' and z.report.structural.candidate==t);run(z,ctx,t,rr,pr,nodes,[],rs,ps,t)
  def timeout(name,raw,recs,lim):return l.worker_scan(name,raw,recs,lim,timeout=0 if name==s.SLOTS[0] else 4)
  cases+=1;z=l.assess(ctx,ctx.catalog,t,parts,rs,ps,w,root,b,second=timeout);check('actual_subprocess_timeout',z.status=='LOCALIZED_HOLD' and any(q.name==s.SLOTS[0] and q.status=='SECONDARY_HOLD:TimeoutExpired' for q in z.rails) and z.report.structural.candidate==t)
 # Malformed provider/policy does not remove independently pinned complete structure.
 cases+=1;z=l.assess(ctx,ctx.catalog,t,parts,rs,ps,w,b'bad',b);check('policy_binding_independent',z.status=='LOCALIZED_HOLD' and z.report.structural.candidate==t and not z.report.structural.scopes and z.report.primary=='LOCAL_EVIDENCE_ONLY')
out={'seed':20261203,'python':sys.version,'cases':cases,'counts':dict(counts),'total':sum(counts.values()),'matched':sum(counts.values())-len(errors),'failures':errors,'single_carrier_fault_surviving_scopes':gain,'single_carrier_fault_full_candidates':rescue,'actual_d11_coarse_comparisons':coarse}
Path('results-'+sys.argv[1]+'.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2));assert not errors
