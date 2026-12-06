"""D5 research: dependency-scoped evidence, never partial admission."""
import h01 as h, distributed as s, damage as d, salvage as v, coverage as c
from dataclasses import dataclass
SCOPE='dependency-policy-fixture'

def policy(t, w, edges):
    return h.evidence_envelope(h.dump({'catalog':h.sha(t),'inventory':h.sha(w),'edges':[{'slot':i+4,'source':a,'target':b} for i,(a,b) in enumerate(edges)]}),SCOPE)

def read_policy(raw,pin,w,wpin,catalog):
    inv=s.inventory(w,wpin); h.require(inv['catalog']==catalog,'CATALOG_CONFLICT')
    x=h.parse(s.read_one(raw,pin,SCOPE)); h.shape(x,'catalog inventory edges')
    h.require(x['catalog']==catalog and x['inventory']==wpin,'POLICY_BINDING')
    es=h.seq(x['edges'],s.MAX_RECORDS); h.require(len(es)==len(inv['records'])-4,'DEPENDENCY_COMPLETENESS')
    pairs=set()
    for i,e in enumerate(es,4):
        h.shape(e,'slot source target'); a,b=e['source'],e['target']
        h.require(type(e['slot']) is int and e['slot']==i and type(a) is str and type(b) is str and a in d.IDS and b in d.IDS and (a,b) not in pairs,'DEPENDENCY_EDGE')
        h.require(h.sha(s.record(i,'relation',[a,b]))==inv['records'][i]['digest'],'DEPENDENCY_RECORD_BINDING')
        pairs.add((a,b))
    h.require(h.acyclic(set(d.IDS),pairs),'DEPENDENCY_CYCLE')
    return tuple((e['slot'],e['source'],e['target']) for e in es)

def required(edges,target):
    h.require(target in d.IDS,'UNKNOWN_TARGET'); nodes={target}
    for _ in d.IDS:
        nodes.update(a for _,a,b in edges if b in nodes)
    return frozenset([d.IDS.index(n) for n in nodes]+[i for i,a,b in edges if b in nodes])

def plan(edges,slots,sizes,target,mode):
    rails=s.SLOTS; masks=c.subsets(rails); base=[f for f in masks if len(f)<=1]; strong=[f for f in masks if len(f)<=2]
    priority=required(edges,target) if mode=='dependency' else frozenset([d.IDS.index(target)]) if mode=='descriptor' else frozenset(slots) if mode=='triple' else frozenset()
    return c.place(rails,sizes,{k:strong if k in priority else base for k in slots})

@dataclass(frozen=True)
class Assessment:
    status:str
    required:tuple=()
    missing:tuple=()
    full_status:str='UNESTABLISHED'
    authority:bool=False
    effects:int=0
    original_released:bool=False

def assess(carriers,w,wpin,catalog,p,ppin,target):
    try:
        edges=read_policy(p,ppin,w,wpin,catalog); need=required(edges,target)
    except (h.Hold,TypeError,ValueError,KeyError,AttributeError) as e:
        return Assessment('HOLD_POLICY')
    r=v.recover(carriers,w,wpin,catalog)
    if r.status not in ('EXACT_CANDIDATE','HOLD_INCOMPLETE'):
        return Assessment('HOLD_EVIDENCE',tuple(sorted(need)),tuple(sorted(need)),r.status)
    # D2's descriptor slots are a fixture convention, not a proof of identity.
    # Re-examine the same bounded evidence and validate descriptor semantics.
    try:
        inv=s.inventory(w,wpin); observed={}
        for name,raw in carriers.items():
            _,values=v.examine(name,raw,inv['records'])
            for slot,value in values.items():
                if slot in observed: h.require(observed[slot]==value,'REEXAMINATION_CONFLICT')
                observed[slot]=value
        h.require(set(observed)==set(r.accepted),'REEXAMINATION_MISMATCH')
        for slot in set(r.accepted)&need:
            if slot<4:
                value=observed[slot]; h.shape(value,'id envelope_digest')
                h.require(value['id']==d.IDS[slot] and s.digest(value['envelope_digest']),'DESCRIPTOR_IDENTITY')
    except (h.Hold,TypeError,ValueError,KeyError,AttributeError):
        return Assessment('HOLD_EVIDENCE',tuple(sorted(need)),tuple(sorted(need)),r.status)
    missing=need-set(r.accepted)
    return Assessment('SCOPED_STRUCTURAL_EVIDENCE_ONLY' if not missing else 'HOLD_SCOPE',tuple(sorted(need)),tuple(sorted(missing)),r.status)
