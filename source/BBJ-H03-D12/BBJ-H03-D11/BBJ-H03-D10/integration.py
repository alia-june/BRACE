"""D10 research facade. No writes, execution, admission, or authority.
Independent positive occurrence verifier; not an independent exhaustive scanner.
"""
from dataclasses import dataclass
from pathlib import Path
import sys, json, base64, hashlib
sys.path.insert(0,str(Path(__file__).resolve().parent/'BBJ-H03-D9'))
import profiles as p
h,s,d=p.h,p.s,p.d

def sha(raw): return hashlib.sha256(raw).hexdigest()
def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate')
        out[k]=v
    return out

def reject(_): raise ValueError('number')
def parse(raw):
    if type(raw) is not bytes or len(raw)>h.B.bytes: raise ValueError('bound')
    return json.loads(raw.decode('utf-8','strict'),object_pairs_hook=unique,parse_constant=reject,parse_float=reject)

def shape(x,keys):
    if type(x) is not dict or set(x)!=set(keys.split()): raise ValueError('shape')
def decode(x):
    shape(x,'codec length digest text')
    if x['codec']!='base64-fixture' or type(x['length']) is not int or not 0<=x['length']<=h.B.cargo or type(x['text']) is not str: raise ValueError('transcription')
    b=base64.b64decode(x['text'],validate=True)
    if len(b)!=x['length'] or base64.b64encode(b).decode('ascii')!=x['text'] or sha(b)!=x['digest']: raise ValueError('cargo')
    return b

def envelope(raw,pin,scope):
    if sha(raw)!=pin: raise ValueError('pin')
    x=parse(raw);shape(x,'profile scope revision blocks')
    if (x['profile'],x['scope'],x['revision'])!=(h.CONTRACT,scope,'e1') or type(x['blocks']) is not list or len(x['blocks'])!=2: raise ValueError('envelope')
    a,b=x['blocks'];shape(a,'id role body')
    if a['id']!={'qualifier':scope,'normal':'payload'} or a['role']!='cargo' or b!={'id':{'qualifier':scope,'normal':'last'},'role':'terminal','body':{'references':[],'assurance':[]}}: raise ValueError('framing')
    return decode(a['body'])

def catalog_values(ctx,raw,pin):
    p.profile(ctx)
    if type(raw) is not bytes or sha(raw)!=pin: raise ValueError('catalog pin')
    x=h.parse(raw); vals=x['blocks'][-1]['body']; values=vals['fragments']+vals['relations']; p.validate_values(ctx.nodes,values)
    if len(values)>p.profile(ctx).max_records or raw!=p.catalog(ctx,values): raise ValueError('catalog shape')
    return values

def descriptors_from_occurrences(ctx,rails,w,reports):
    # Inventory is independently pinned; reject false positive occurrences and
    # report omissions of supplied rails. No claim of exhaustive discovery.
    inv=parse(envelope(w,ctx.inventory,'d9-inventory'));shape(inv,'profile subject revision catalog records')
    if (inv['profile'],inv['subject'],inv['revision'],inv['catalog'])!=(ctx.profile,list(ctx.subject),ctx.revision,ctx.catalog): raise ValueError('inventory context')
    records=inv['records'];n=len(ctx.nodes)
    if type(records) is not list or not n<=len(records)<=p.profile(ctx).max_records: raise ValueError('inventory count')
    for i,r in enumerate(records):
        shape(r,'slot kind digest')
        if type(r['slot']) is not int or r['slot']!=i or r['kind']!=('fragment' if i<n else 'relation') or not s.digest(r['digest']): raise ValueError('inventory row')
    if len(reports)!=len(rails) or {r.name for r in reports}!=set(rails): raise ValueError('report coverage')
    found={}
    for report in reports:
        raw=rails[report.name]
        if type(raw) is not bytes or len(raw)>h.B.bytes or report.digest!=sha(raw): raise ValueError('carrier binding')
        if report.scan!='COMPLETE': continue
        if len(report.occurrences)>p.v.MAX_CANDIDATES: raise ValueError('occurrence budget')
        for o in report.occurrences:
            if o.status!='CONTENT_EQUIVALENT': continue
            if type(o.slot) is not int or not 0<=o.slot<len(records) or type(o.offset) is not int or type(o.length) is not int or not 0<=o.offset<len(raw) or not 0<o.length<=p.v.MAX_SLICE or o.offset+o.length>len(raw): raise ValueError('occurrence bounds')
            block=raw[o.offset:o.offset+o.length]
            if sha(block)!=o.digest: raise ValueError('occurrence digest')
            x=parse(block);shape(x,'id role body')
            if x['id']!={'qualifier':report.name,'normal':str(o.slot)} or x['role']!='cargo': raise ValueError('occurrence identity')
            rec=records[o.slot]; payload=parse(envelope(decode(x['body']),rec['digest'],'terminal-record:'+str(o.slot)));shape(payload,'slot kind value')
            if type(payload['slot']) is not int or payload['slot']!=o.slot or payload['kind']!=rec['kind']: raise ValueError('record identity')
            if o.slot<n:
                value=payload['value'];shape(value,'id envelope_digest')
                if value['id']!=ctx.nodes[o.slot] or not s.digest(value['envelope_digest']): raise ValueError('descriptor identity')
                if value['id'] in found and found[value['id']]!=value['envelope_digest']: raise ValueError('descriptor conflict')
                found[value['id']]=value['envelope_digest']
    return found

def try_read(raw,pin,node):
    try: return envelope(raw,pin,'fragment:'+node)
    except Exception: return None

@dataclass(frozen=True)
class Report:
    primary:str
    structural:object
    evidence:str
    cargo:tuple=()
    recovered:tuple=()
    dependency_hold:tuple=()
    authority:bool=False
    effects:int=0
    execution:str='DENIED'
    original_released:bool=False

def bounded_map(ctx,m):
    if type(m) is not dict or set(m)-set(ctx.nodes) or any(type(v) is not bytes or len(v)>h.B.bytes for v in m.values()): raise ValueError('cargo map')
    return m

def assess(ctx,local_pin,original,parts,rails,policies,w,root,binding,alternates=None):
    # Local catalog pin and external context supplied by receiver, not cargo.
    # Local computation is not dependent on witness or policy availability.
    primary='HOLD'
    try:
        vals=catalog_values(ctx,original,local_pin)
        bounded_map(ctx,parts)
        if all(try_read(parts.get(v['id']),v['envelope_digest'],v['id']) is not None for v in vals[:len(ctx.nodes)]): primary='LOCAL_EVIDENCE_ONLY'
    except Exception: pass
    try:
        structural=p.assess(ctx,rails,policies,w,root,binding)
        if type(structural) is not p.Outcome or structural.authority is not False or type(structural.effects) is not int or structural.effects!=0 or structural.original_released is not False or structural.execution!='DENIED': raise ValueError('structural result contract')
        if structural.candidate is not None: catalog_values(ctx,structural.candidate,ctx.catalog)
    except Exception:
        structural=p.Outcome(reason='STRUCTURAL_RESULT_HOLD')
    try:
        p.profile(ctx)
        bounded_map(ctx,parts)
        alternates=bounded_map(ctx,{} if alternates is None else alternates)
        vals=None
        for raw in (original,structural.candidate):
            try: vals=catalog_values(ctx,raw,ctx.catalog);break
            except Exception: pass
        if vals is not None:
            anchors={v['id']:v['envelope_digest'] for v in vals[:len(ctx.nodes)]}; evidence='COMPLETE_CATALOG'
        else:
            anchors=descriptors_from_occurrences(ctx,rails,w,structural.structural_observations); evidence='PARTIAL_DESCRIPTOR_ONLY'
        states=[];recovered=[];failed=set()
        for node in ctx.nodes:
            pin=anchors.get(node)
            if pin is None: states.append((node,'UNKNOWN'));failed.add(node);continue
            if try_read(parts.get(node),pin,node) is not None: states.append((node,'INTACT'));continue
            failed.add(node); alt=d.recover_alternate((alternates or {}).get(node),pin,node)
            if alt is not None and sha(d.shard(node,alt))==pin: states.append((node,'RECOVERY_CANDIDATE'));recovered.append((node,alt))
            else: states.append((node,'MISSING' if node not in parts else 'FRACTURED'))
        # An alternate never clears the original fault. Unknown dependency graph
        # conservatively holds every node; descriptor evidence grants no placement.
        hold=tuple(sorted(h.closure(set(ctx.nodes),set(map(tuple,vals[len(ctx.nodes):])),failed))) if vals is not None else tuple(sorted(ctx.nodes))
        return Report(primary,structural,evidence,tuple(states),tuple(recovered),hold)
    except Exception: return Report(primary,structural,'HOLD_EVIDENCE',dependency_hold=tuple(sorted(ctx.nodes)) if type(ctx) is p.Context else ())
