"""D11 research guard. Independent bounded candidate enumeration, no authority.
Shared JSON/hash library, fixture trust and process; not an OS resource guard.
"""
from dataclasses import dataclass
from pathlib import Path
import sys,json
sys.path.insert(0,str(Path(__file__).resolve().parent/'BBJ-H03-D10'))
import integration as g
from semantic import verify_claim
p,h,s,d=g.p,g.h,g.s,g.d

@dataclass(frozen=True)
class Limits:
    input_bytes:int=6*h.B.bytes
    suffix_bytes:int=48*1024*1024
    candidates:int=6*p.v.MAX_CANDIDATES

class Exhausted(Exception): pass
class Meter:
    def __init__(self,limits): self.limits=limits; self.bytes=0; self.count=0
    def charge(self,n):
        if self.bytes+n>self.limits.suffix_bytes or self.count+1>self.limits.candidates: raise Exhausted('AGGREGATE_SCAN_BUDGET')
        self.bytes+=n; self.count+=1

def check_tree(x):
    todo=[(x,0)]; count=0
    while todo:
        x,k=todo.pop(); count+=1
        if count>h.B.nodes: raise ValueError('nodes')
        if isinstance(x,(dict,list)) and k>=h.B.depth: raise ValueError('depth')
        if isinstance(x,dict): todo.extend((v,k+1) for pair in x.items() for v in pair)
        elif isinstance(x,list): todo.extend((v,k+1) for v in x)
        elif isinstance(x,str) and any(0xd800<=ord(c)<=0xdfff for c in x): raise ValueError('surrogate')

def integer(x):
    if len(x)>10: raise ValueError('integer')
    return int(x)
DEC=json.JSONDecoder(object_pairs_hook=g.unique,parse_float=g.reject,parse_constant=g.reject,parse_int=integer)

@dataclass(frozen=True)
class Observation:
    name:str
    digest:str
    status:str
    accepted:tuple
    values:tuple
    examined:int

def second_scan(name,raw,records,meter):
    """Enumerate every literal opening brace, then use JSON raw_decode to
    determine the candidate end, independently of D3's brace-stack slicer.
    Charge every suffix before decoding; invalid external UTF-8 is surrogateescaped.
    Positive records must meet the original exact pinned record profile.
    """
    positives=[]; values={}; count=0; work=0
    for i,c in enumerate(raw):
        if c!=123: continue
        count+=1
        if count>p.v.MAX_CANDIDATES: return Observation(name,g.sha(raw),'HOLD',tuple(positives),(),count)
        n=min(len(raw)-i,p.v.MAX_SLICE)
        try: meter.charge(n)
        except Exhausted: return Observation(name,g.sha(raw),'BUDGET_HOLD',tuple(positives),(),count)
        # Independent decoder does not reproduce D3's work calculation; enforce
        # its separate conservative cap on charged suffix work per carrier.
        work+=n
        if work>=p.v.MAX_SCAN_WORK: return Observation(name,g.sha(raw),'HOLD',tuple(positives),(),count)
        try:
            text=raw[i:i+n].decode('utf-8','surrogateescape'); x,end=DEC.raw_decode(text)
            block=text[:end].encode('utf-8','surrogateescape'); check_tree(x)
            g.shape(x,'id role body');g.shape(x['id'],'qualifier normal')
            if x['id']['qualifier']!=name or x['role']!='cargo': continue
            normal=x['id']['normal']
            if type(normal) is not str or not normal.isascii() or not normal.isdecimal() or len(normal)>2: continue
            k=int(normal)
            if str(k)!=normal or not 0<=k<len(records): continue
            rec=records[k]; value=g.parse(g.envelope(g.decode(x['body']),rec['digest'],'terminal-record:'+str(k)))
            check_tree(value);g.shape(value,'slot kind value')
            if type(value['slot']) is not int or value['slot']!=k or value['kind']!=rec['kind']: continue
            if k in values and values[k]!=value['value']: raise Exhausted('CONFLICT')
            values[k]=value['value'];positives.append((i,len(block),g.sha(block),k))
        except (ValueError,TypeError,KeyError,UnicodeError,RecursionError): continue
    return Observation(name,g.sha(raw),'COMPLETE',tuple(positives),tuple(sorted(values.items())),count)

def lane(rails,allowed,records,reports,meter,observations):
    if type(rails) is not dict or set(rails)-set(allowed): raise ValueError('RAIL_SET')
    if type(reports) is not tuple or len(reports)!=len(rails) or {r.name for r in reports}!=set(rails): raise ValueError('REPORT_COVERAGE')
    found={}; faults=[]; by_name={r.name:r for r in reports}
    for name,raw in sorted(rails.items()):
        a=second_scan(name,raw,records,meter);observations.append(a); b=by_name[name]
        if b.digest!=a.digest or b.scan!=a.status: faults.append((name,'SCAN_STATUS_DISAGREEMENT'));continue
        if a.status!='COMPLETE': faults.append((name,'INCOMPLETE_SCAN'));continue
        claims=tuple((o.offset,o.length,o.digest,o.slot) for o in b.occurrences if o.status=='CONTENT_EQUIVALENT')
        if any(type(i) is not int or type(n) is not int or type(k) is not int for i,n,_,k in claims) or sorted(claims)!=sorted(a.accepted): faults.append((name,'OCCURRENCE_DISAGREEMENT'));continue
        for k,v in a.values:
            if k in found and found[k]!=v: faults.append((name,'CONFLICT'))
            found[k]=v
    return found,tuple(faults)

def local(ctx,pin,original,parts):
    try:
        vals=g.catalog_values(ctx,original,pin);g.bounded_map(ctx,parts)
        if all(g.try_read(parts.get(v['id']),v['envelope_digest'],v['id']) is not None for v in vals[:len(ctx.nodes)]):return 'LOCAL_EVIDENCE_ONLY'
    except Exception: pass
    return 'HOLD'

def cargo_claim(ctx,original,candidate,found,parts,alternates,report):
    """Recompute byte-evidence claims from agreed raw records, not instrument status.
    Shared envelope/alternate codec contracts remain common-mode dependencies.
    """
    try:
        g.bounded_map(ctx,parts);alts=g.bounded_map(ctx,{} if alternates is None else alternates)
        vals=None
        for raw in (original,candidate):
            try: vals=g.catalog_values(ctx,raw,ctx.catalog);break
            except Exception: pass
        if vals is not None:
            anchors={v['id']:v['envelope_digest'] for v in vals[:len(ctx.nodes)]}; evidence='COMPLETE_CATALOG'
        else:
            anchors={};evidence='PARTIAL_DESCRIPTOR_ONLY'
            for k,v in found.items():
                if k>=len(ctx.nodes):continue
                g.shape(v,'id envelope_digest')
                if v['id']!=ctx.nodes[k] or not s.digest(v['envelope_digest']):raise ValueError('DESCRIPTOR')
                anchors[v['id']]=v['envelope_digest']
        states=[];recovered=[];failed=set()
        for node in ctx.nodes:
            pin=anchors.get(node)
            if pin is None:states.append((node,'UNKNOWN'));failed.add(node);continue
            try: g.envelope(parts.get(node),pin,'fragment:'+node);states.append((node,'INTACT'));continue
            except Exception: pass
            failed.add(node)
            alt=d.recover_alternate(alts.get(node),pin,node)
            if alt is not None and g.sha(d.shard(node,alt))==pin:states.append((node,'RECOVERY_CANDIDATE'));recovered.append((node,alt))
            else:states.append((node,'MISSING' if node not in parts else 'FRACTURED'))
        holds=set(ctx.nodes) if vals is None else set(failed)
        if vals is not None:
            # Fixed-point edge propagation, rather than D10's queue traversal.
            for _ in ctx.nodes:
                holds.update(b for a,b in vals[len(ctx.nodes):] if a in holds)
        expected=(evidence,tuple(states),tuple(recovered),tuple(sorted(holds)))
    except Exception:expected=('HOLD_EVIDENCE',(),(),tuple(sorted(ctx.nodes)))
    actual=(report.evidence,report.cargo,report.recovered,report.dependency_hold)
    return actual==expected and type(report.cargo) is tuple and type(report.recovered) is tuple and type(report.dependency_hold) is tuple

@dataclass(frozen=True)
class Result:
    status:str
    report:object
    faults:tuple=()
    observations:tuple=()
    input_bytes:int=0
    suffix_bytes:int=0
    candidates:int=0
    authority:bool=False
    effects:int=0
    execution:str='DENIED'
    original_released:bool=False

def assess(ctx,local_pin,original,parts,rails,policies,w,root,binding,alternates=None,*,limits=Limits(),instrument=g.assess):
    primary=local(ctx,local_pin,original,parts);meter=Meter(limits);observations=[];faults=[];size=0
    def hold(reason):
        return Result('HOLD_OBSERVATION',g.Report(primary,p.Outcome(reason=reason),'HOLD_EVIDENCE',dependency_hold=tuple(sorted(ctx.nodes)) if type(ctx) is p.Context else ()),tuple(faults)+(('external',reason),),tuple(observations),size,meter.bytes,meter.count)
    try:
        p.profile(ctx)
        if type(limits) is not Limits or any(type(v) is not int or v<0 for v in (limits.input_bytes,limits.suffix_bytes,limits.candidates)): return hold('LIMIT_PROFILE')
        for m,allowed in ((rails,s.SLOTS),(policies,p.z.POLICY_RAILS)):
            if type(m) is not dict or set(m)-set(allowed) or any(type(v) is not bytes or len(v)>h.B.bytes for v in m.values()):return hold('RAIL_BOUND')
            size+=sum(map(len,m.values()))
        if size>limits.input_bytes:return hold('AGGREGATE_INPUT_BUDGET')
        # Independently validate expected inventory and directory, before instrument.
        inv=p.unpack(w,ctx.inventory,'d9-inventory');g.shape(inv,'profile subject revision catalog records')
        if (inv['profile'],inv['subject'],inv['revision'],inv['catalog'])!=(ctx.profile,list(ctx.subject),ctx.revision,ctx.catalog):return hold('INVENTORY_CONTEXT')
        records=inv['records'];n=len(ctx.nodes)
        if type(records) is not list or not n<=len(records)<=p.profile(ctx).max_records:return hold('INVENTORY_COUNT')
        for i,r in enumerate(records):
            g.shape(r,'slot kind digest')
            if type(r['slot']) is not int or r['slot']!=i or r['kind']!=('fragment' if i<n else 'relation') or not s.digest(r['digest']):return hold('INVENTORY_ROW')
        # Snapshot maps and give the instrument separate mappings; no mutation of
        # the observations being compared through shared dict references.
        rails,policies=dict(rails),dict(policies)
        report=instrument(ctx,local_pin,original,dict(parts) if type(parts) is dict else parts,dict(rails),dict(policies),w,root,binding,dict(alternates) if type(alternates) is dict else alternates)
        if type(report) is not g.Report or report.primary!=primary or report.authority is not False or type(report.effects) is not int or report.effects!=0 or report.original_released is not False or report.execution!='DENIED':return hold('REPORT_CONTRACT')
        q=report.structural
        if type(q) is not p.Outcome or q.authority is not False or type(q.effects) is not int or q.effects!=0 or q.original_released is not False or q.execution!='DENIED':return hold('STRUCTURAL_CONTRACT')
        found,err=lane(rails,s.SLOTS,records,q.structural_observations,meter,observations);faults.extend(err)
        if faults:return hold('STRUCTURAL_OBSERVATION_DISAGREEMENT')
        candidate=None
        if len(found)==len(records):
            vals=[found[i] for i in range(len(records))];p.validate_values(ctx.nodes,vals);candidate=p.catalog(ctx,vals)
            if g.sha(candidate)!=ctx.catalog:return hold('CATALOG_PIN')
        if candidate!=q.candidate or q.structural!=('EXACT_CANDIDATE' if candidate is not None else 'HOLD_INCOMPLETE'):return hold('CANDIDATE_DISAGREEMENT')
        # An unavailable policy binding need not invalidate verified primary.
        x=p.unpack(binding,ctx.binding,'d9-binding');g.shape(x,'profile subject revision catalog inventory directory purpose provider')
        if (x['profile'],x['subject'],x['revision'],x['catalog'],x['inventory'],x['purpose'],x['provider'])!=(ctx.profile,list(ctx.subject),ctx.revision,ctx.catalog,ctx.inventory,'scope-evidence-only','fixture-only'):return hold('BINDING_CONTEXT')
        di=p.unpack(root,x['directory'],'d9-directory');g.shape(di,'profile catalog inventory nodes')
        if (di['profile'],di['catalog'],di['inventory'])!=(ctx.profile,ctx.catalog,ctx.inventory):return hold('DIRECTORY_CONTEXT')
        directory=di['nodes']
        if type(directory) is not list or len(directory)!=n:return hold('DIRECTORY_COUNT')
        pr=[{'slot':i,'kind':'policy','digest':r['digest']} for i,r in enumerate(directory)]
        pol,err=lane(policies,p.z.POLICY_RAILS,pr,q.policy_observations,meter,observations);faults.extend(err)
        if faults:return hold('POLICY_OBSERVATION_DISAGREEMENT')
        facts=p.normalized(ctx.nodes,records,directory,found,pol,ctx.catalog,ctx.inventory)
        if type(q.scopes) is not tuple or len(q.scopes)!=n or not verify_claim(facts,dict(q.scopes)):return hold('SEMANTIC_DISAGREEMENT')
        if q.policy!=('POLICY_COMPLETE' if len(pol)==n else 'POLICY_PARTIAL') or q.semantic!='MATCH':return hold('POLICY_STATUS_DISAGREEMENT')
        if not cargo_claim(ctx,original,candidate,found,parts,alternates,report):return hold('CARGO_RESULT_DISAGREEMENT')
        return Result('OBSERVATIONS_MATCH',report,(),tuple(observations),size,meter.bytes,meter.count)
    except Exhausted as e:return hold(str(e))
    except Exception as e:return hold('EXTERNAL_UNVERIFIED:'+type(e).__name__)
