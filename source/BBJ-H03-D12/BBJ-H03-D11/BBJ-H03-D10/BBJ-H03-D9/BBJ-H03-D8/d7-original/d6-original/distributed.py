"""H03-D2: structural recovery fixture; no effects or actual trust service."""
import h01 as h
import damage as d
from dataclasses import dataclass

SLOTS=('rail-A','rail-B','rail-C')
MAX_RECORDS=16
MAX_CARRIER_BYTES=3*h.B.bytes

def read_one(raw,anchor,scope):
    _,p=h.lattice(raw,anchor,scope)
    h.require(len(p)==1,'ONE_CARGO_REQUIRED')
    return next(iter(p.values()))

def record(slot,kind,value):
    return h.evidence_envelope(h.dump({'slot':slot,'kind':kind,'value':value}), 'terminal-record:'+str(slot))

def make_carrier(name,records):
    return h.dump({'profile':h.CONTRACT,'scope':name,'revision':'e1','blocks':[
        {'id':{'qualifier':name,'normal':str(k)},'role':'cargo','body':h.transcribe(raw)} for k,raw in sorted(records.items())
    ]+[{'id':{'qualifier':name,'normal':'last'},'role':'terminal','body':{'references':[],'assurance':[]}}]})

def read_carrier(name,raw):
    h.require(type(raw) is bytes and len(raw)<=h.B.bytes,'CARRIER_BOUND')
    _,p=h.lattice(raw,h.sha(raw),name) # framing only, never origin proof
    h.require(len(p)<=MAX_RECORDS,'CARRIER_COUNT')
    out={}
    for (q,s),v in p.items():
        h.require(q==name and s.isascii() and s.isdecimal() and len(s)<=2,'CARRIER_SLOT')
        k=int(s); h.require(str(k)==s and k<MAX_RECORDS,'CARRIER_SLOT'); out[k]=v
    return out

def digest(s):
    return type(s) is str and len(s)==64 and all(c in '0123456789abcdef' for c in s)

def make_fixture(parts,relations):
    t=d.manifest(parts,relations); parsed=h.parse(t)['blocks'][-1]['body']
    values=[('fragment',v) for v in parsed['fragments']]+[('relation',v) for v in parsed['relations']]
    records={i:record(i,k,v) for i,(k,v) in enumerate(values)}
    h.require(len(records)<=MAX_RECORDS,'RECORD_COUNT')
    # each record resides in two carriers; no individual carrier is a full backup
    carriers={name:make_carrier(name,{i:r for i,r in records.items() if i%3!=j}) for j,name in enumerate(SLOTS)}
    w=h.evidence_envelope(h.dump({'catalog':h.sha(t),'revision':'r1','records':[{'slot':i,'kind':k,'digest':h.sha(records[i])} for i,(k,v) in enumerate(values)]}),'structural-witness')
    return t,records,carriers,w

def inventory(w,anchor):
    h.require(type(w) is bytes and digest(anchor),'WITNESS_UNVERIFIED')
    x=h.parse(read_one(w,anchor,'structural-witness')); h.shape(x,'catalog revision records')
    h.require(digest(x['catalog']) and x['revision']=='r1','WITNESS_SUBJECT')
    rr=h.seq(x['records'],MAX_RECORDS); h.require(len(rr)>=4,'WITNESS_COMPLETENESS')
    for i,r in enumerate(rr):
        h.shape(r,'slot kind digest'); h.require(type(r['slot']) is int and r['slot']==i and r['kind']==('fragment' if i<4 else 'relation') and digest(r['digest']),'WITNESS_RECORD')
    return x

def read_record(raw,expected):
    x=h.parse(read_one(raw,expected['digest'],'terminal-record:'+str(expected['slot'])))
    h.shape(x,'slot kind value'); h.require(type(x['slot']) is int and x['slot']==expected['slot'] and x['kind']==expected['kind'],'RECORD_BINDING')
    return x['value']

def rebuild(values):
    return h.dump({'profile':d.PROFILE,'scope':'catalog','revision':'r1','blocks':[
        {'role':'reserved','id':'reserved','body':{'sentinel':'RESERVED'}},
        {'role':'terminal','id':'terminal','body':{'fragments':values[:4],'relations':values[4:]}}]})

@dataclass(frozen=True)
class Result:
    status:str
    missing:tuple=()
    rejected:tuple=()
    accepted:tuple=()
    candidate:bytes|None=None
    authority:bool=False
    effects:int=0

def recover(carriers,w,anchor,expected_catalog=None):
    # External review only; no primary control or write handles.
    try:
        x=inventory(w,anchor)
        if expected_catalog is not None:
            h.require(digest(expected_catalog) and x['catalog']==expected_catalog,'CONFLICTED_ANCHORS')
        h.require(type(carriers) is dict and set(carriers)<=set(SLOTS),'CARRIER_SET')
        h.require(sum(len(v) for v in carriers.values() if type(v) is bytes)<=MAX_CARRIER_BYTES,'AGGREGATE_BUDGET')
    except (h.Hold,TypeError,ValueError,KeyError) as e: return Result('HOLD_INVENTORY',rejected=(str(e),))
    found={}; rejected=[]
    for name in SLOTS:
        if name not in carriers: continue
        try: p=read_carrier(name,carriers[name])
        except (h.Hold,TypeError,ValueError,KeyError) as e:
            rejected.append((name,'CARRIER',str(e))); continue
        for k,raw in p.items():
            if k>=len(x['records']): rejected.append((name,k,'UNKNOWN_RECORD')); continue
            try: v=read_record(raw,x['records'][k])
            except (h.Hold,TypeError,ValueError,KeyError) as e:
                rejected.append((name,k,str(e))); continue
            if k in found and found[k]!=v: return Result('HOLD_CONFLICT',rejected=tuple(rejected))
            found[k]=v
    missing=tuple(i for i in range(len(x['records'])) if i not in found)
    if missing: return Result('HOLD_INCOMPLETE',missing,tuple(rejected),tuple(sorted(found)))
    try:
        candidate=rebuild([found[i] for i in range(len(x['records']))]); d.read_catalog(candidate)
        h.require(h.sha(candidate)==x['catalog'],'CATALOG_ANCHOR_MISMATCH')
    except (h.Hold,TypeError,ValueError,KeyError) as e: return Result('HOLD_RECONSTRUCTION',(),tuple(rejected)+(('catalog',str(e)),),tuple(sorted(found)))
    return Result('EXACT_CANDIDATE',(),tuple(rejected),tuple(sorted(found)),candidate)
