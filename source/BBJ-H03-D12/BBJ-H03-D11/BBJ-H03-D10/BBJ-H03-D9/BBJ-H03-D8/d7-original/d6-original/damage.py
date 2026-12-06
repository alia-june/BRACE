"""BBJ H03-D: bounded distributed damage/recovery fixture, no effects.
Expected digests are simulated independently supplied anchors, not real Fortress.
"""
import h01 as h
from dataclasses import dataclass

IDS=('a','b','c','d')
PROFILE='BBJ-DAMAGE-FIXTURE-1'

def shard(i,raw): return h.evidence_envelope(raw,'fragment:'+i)
def manifest(parts,relations=None):
    return h.dump({'profile':PROFILE,'scope':'catalog','revision':'r1','blocks':[
        {'role':'reserved','id':'reserved','body':{'sentinel':'RESERVED'}},
        {'role':'terminal','id':'terminal','body':{
            'fragments':[{ 'id':i,'envelope_digest':h.sha(parts[i])} for i in IDS],
            'relations':relations if relations is not None else [['a','b'],['b','c']]}}]})
def read_catalog(raw):
    x=h.parse(raw); h.shape(x,'profile scope revision blocks'); h.require(x['profile']==PROFILE and x['scope']=='catalog' and x['revision']=='r1','CATALOG_PROFILE')
    bs=h.seq(x['blocks'],8); h.require(len(bs)==2,'CATALOG_COUNT')
    h.require(bs[0]=={'role':'reserved','id':'reserved','body':{'sentinel':'RESERVED'}},'RESERVED')
    t=bs[1]; h.shape(t,'role id body'); h.require(t['role']=='terminal' and t['id']=='terminal','TERMINAL')
    b=t['body']; h.shape(b,'fragments relations'); m={}
    for r in h.seq(b['fragments'],4):
        h.shape(r,'id envelope_digest'); i=r['id']; d=r['envelope_digest']; h.require(type(i) is str and i in IDS and i not in m,'FRAGMENT_ID'); h.require(type(d) is str and len(d)==64 and all(c in '0123456789abcdef' for c in d),'DIGEST'); m[i]=d
    h.require(set(m)==set(IDS),'FRAGMENT_SET')
    edges=set()
    for e in h.seq(b['relations'],12):
        h.require(type(e) is list and len(e)==2 and all(type(i) is str and i in m for i in e),'RELATION'); p=tuple(e); h.require(p not in edges,'DUPLICATE_RELATION'); edges.add(p)
    h.require(h.acyclic(set(m),edges),'RELATION_CYCLE')
    return m,edges

def read_shard(raw,anchor,i):
    h.require(type(raw) is bytes and len(raw)<=h.B.bytes,'SHARD_BOUND')
    _, p=h.lattice(raw,anchor,'fragment:'+i); h.require(len(p)==1,'SHARD_COUNT'); return next(iter(p.values()))

def alternate_hex(i,raw):
    return h.evidence_envelope(raw.hex().encode('ascii'),'hex-alternate:'+i)

def recover_alternate(raw,anchor,i):
    # Try the admitted original representation, then an explicit alternate profile.
    v=attempt(read_shard,raw,anchor,i)
    if v is not None: return v
    if type(raw) is not bytes or len(raw)>h.B.bytes: return None
    def decode():
        _,p=h.lattice(raw,h.sha(raw),'hex-alternate:'+i)
        h.require(len(p)==1,'ALTERNATE_COUNT'); t=next(iter(p.values()))
        h.require(len(t)<=2*h.B.cargo and len(t)%2==0 and all(c in b'0123456789abcdef' for c in t),'ALTERNATE_HEX')
        v=bytes.fromhex(t.decode('ascii'))
        # The alternative itself is not authenticated. Reconstruction must match
        # the independently expected original envelope, not its own assertions.
        h.require(h.sha(shard(i,v))==anchor,'ALTERNATE_EQUIVALENCE')
        return v
    return attempt(decode)

def attempt(fn,*args):
    try: return fn(*args)
    except (h.Hold,TypeError,ValueError,KeyError,AttributeError): return None

def read_witness(raw,anchor):
    if raw is None or anchor is None: return None
    _,p=h.lattice(raw,anchor,'damage-witness'); h.require(len(p)==1,'WITNESS_COUNT')
    w=h.parse(next(iter(p.values()))); h.shape(w,'catalog fragments'); h.require(type(w['catalog']) is str and len(w['catalog'])==64,'WITNESS_CATALOG'); h.require(type(w['fragments']) is dict and set(w['fragments'])==set(IDS) and all(type(x) is str and len(x)==64 for x in w['fragments'].values()),'WITNESS_FRAGMENTS'); return w

def witness_fixture(t,parts): return h.evidence_envelope(h.dump({'catalog':h.sha(t),'fragments':{i:h.sha(parts[i]) for i in IDS}}),'damage-witness')

def primary(t,parts,anchor):
    # Witness is not an argument and cannot influence this result.
    record=attempt(read_catalog,t) if type(t) is bytes and h.sha(t)==anchor else None
    if record is None: return 'HOLD'
    m,_=record
    return 'LOCAL_EVIDENCE_ONLY' if all(attempt(read_shard,parts.get(i),m[i],i) is not None for i in IDS) else 'HOLD'

@dataclass(frozen=True)
class Result:
    primary:str
    witness:str
    text:str
    intact:tuple
    damaged:tuple
    unknown:tuple
    recovered:tuple
    unrecovered:tuple
    dependent_hold:tuple
    successor_catalog:bytes|None
    recovered_bytes:dict
    authority:bool=False
    effects:int=0

def assess(t,parts,local_anchor,wraw=None,wanchor=None,tcopy=None,alternates=None):
    pstate=primary(t,parts,local_anchor); w=attempt(read_witness,wraw,wanchor)
    # Separate review domain. Verified fixture witness supersedes a conflicting local anchor
    # for *comparison* only, never changing primary state or authorizing repair.
    anchor=w['catalog'] if w else local_anchor
    witness='UNAVAILABLE_OR_UNVERIFIED' if w is None else ('AGREES_WITH_LOCAL_ANCHOR' if anchor==local_anchor else 'DISAGREES_WITH_LOCAL_ANCHOR')
    tr=attempt(read_catalog,t) if type(t) is bytes and h.sha(t)==anchor else None
    text='INTACT' if tr is not None else 'FRACTURED'
    successor=None
    if tr is None and type(tcopy) is bytes and h.sha(tcopy)==anchor:
        tr=attempt(read_catalog,tcopy)
        if tr is not None: successor=tcopy
    if tr is not None:
        m,edges=tr
        if w and m!=w['fragments']: return Result(pstate,'CONFLICTED_EVIDENCE',text,(),(),IDS,(),IDS,IDS,None,{})
    else:
        m=w['fragments'] if w else {}; edges=None
    intact=[]; damaged=[]; unknown=[]; recovered=[]; unrecovered=[]; out={}
    for i in IDS:
        if i not in m: unknown.append(i); unrecovered.append(i); continue
        v=attempt(read_shard,parts.get(i),m[i],i)
        if v is not None: intact.append(i); continue
        damaged.append(i)
        v=recover_alternate((alternates or {}).get(i),m[i],i)
        if v is not None: recovered.append(i); out[i]=v
        else: unrecovered.append(i)
    affected=tuple(sorted(h.closure(set(IDS),edges,set(damaged)))) if edges is not None else IDS
    return Result(pstate,witness,text,tuple(intact),tuple(damaged),tuple(unknown),tuple(recovered),tuple(unrecovered),affected,successor,out)
