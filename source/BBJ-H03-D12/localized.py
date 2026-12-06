"""D12 research: isolate disputed carriers, not independently supported peers.
No authority or effects. Per-carrier reservations do not establish OS limits.
"""
from pathlib import Path
from dataclasses import dataclass
import sys,json,subprocess,base64
sys.path.insert(0,str(Path(__file__).resolve().parent/'BBJ-H03-D11'))
import completeness as c
from semantic import verify_claim
p,h,s,d,g=c.p,c.h,c.s,c.d,c.g

@dataclass(frozen=True)
class Limits:
    carrier_bytes:int=h.B.bytes
    suffix_bytes:int=p.v.MAX_SCAN_WORK
    candidates:int=p.v.MAX_CANDIDATES

@dataclass(frozen=True)
class Rail:
    name:str
    status:str
    disputed:tuple=()
    observed:tuple=()
    values:tuple=()
    bytes_charged:int=0
    attempts:int=0

@dataclass(frozen=True)
class Result:
    status:str
    report:object
    rails:tuple=()
    faults:tuple=()
    authority:bool=False
    effects:int=0
    execution:str='DENIED'
    original_released:bool=False

def secondary(name,raw,records,lim):
    m=c.Meter(c.Limits(lim.carrier_bytes,lim.suffix_bytes,lim.candidates))
    a=c.second_scan(name,raw,records,m)
    return a,m.bytes,m.count

def worker_scan(name,raw,records,lim,timeout=4):
    """Separate same-host subprocess. No trust or privilege isolation claim."""
    req=json.dumps({'name':name,'raw':base64.b64encode(raw).decode(),'records':records,'limits':vars(lim)})
    cp=subprocess.run([sys.executable,'-I',str(Path(__file__).with_name('worker.py'))],input=req,text=True,capture_output=True,timeout=timeout,check=True)
    if len(cp.stdout)>2*h.B.bytes:raise ValueError('WORKER_OUTPUT_BOUND')
    x=json.loads(cp.stdout); a=x['observation']; c.g.shape(a,'name digest status accepted values examined')
    return c.Observation(a['name'],a['digest'],a['status'],tuple(tuple(v) for v in a['accepted']),tuple((k,v) for k,v in a['values']),a['examined']),x['bytes'],x['count']

def one(name,raw,records,lim,first,second):
    if type(raw) is not bytes or len(raw)>lim.carrier_bytes:return Rail(name,'INPUT_HOLD')
    try:
        a,charged,count=second(name,raw,records,lim)
        if type(a) is not c.Observation or a.name!=name or a.digest!=g.sha(raw) or type(charged) is not int or not 0<=charged<=lim.suffix_bytes or type(count) is not int or not 0<=count<=lim.candidates:raise ValueError('SECONDARY_CONTRACT')
    except Exception as e:return Rail(name,'SECONDARY_HOLD:'+type(e).__name__)
    try:
        b,values=first(name,raw,records)
        if b.name!=name or b.digest!=a.digest:raise ValueError('CARRIER_BINDING')
        if b.scan!='COMPLETE' or a.status!='COMPLETE':return Rail(name,'INCOMPLETE',observed=a.accepted,bytes_charged=charged,attempts=count)
        claims=tuple((o.offset,o.length,o.digest,o.slot) for o in b.occurrences if o.status=='CONTENT_EQUIVALENT')
        if any(type(i) is not int or type(n) is not int or type(k) is not int for i,n,_,k in claims):raise ValueError('CLAIM_TYPE')
        if any(type(i) is not int or type(n) is not int or type(k) is not int for i,n,_,k in a.accepted):raise ValueError('OBSERVATION_TYPE')
        from collections import Counter
        delta=(Counter(claims)-Counter(a.accepted))+(Counter(a.accepted)-Counter(claims))
        if delta or values!=dict(a.values):return Rail(name,'DISAGREEMENT',tuple(sorted({x[3] for x in delta})),a.accepted,bytes_charged=charged,attempts=count)
        # independently verify every reported raw slice and pinned envelope, including policy records
        checked={}
        for i,n,digest,k in a.accepted:
            if not 0<=i<len(raw) or not 0<n<=p.v.MAX_SLICE or i+n>len(raw) or not 0<=k<len(records):raise ValueError('BOUNDS')
            block=raw[i:i+n]
            if g.sha(block)!=digest:raise ValueError('OCCURRENCE_DIGEST')
            x=g.parse(block);g.shape(x,'id role body')
            if x['id']!={'qualifier':name,'normal':str(k)} or x['role']!='cargo':raise ValueError('OCCURRENCE_ID')
            v=g.parse(g.envelope(g.decode(x['body']),records[k]['digest'],'terminal-record:'+str(k)));g.shape(v,'slot kind value')
            if type(v['slot']) is not int or v['slot']!=k or v['kind']!=records[k]['kind']:raise ValueError('RECORD_ID')
            if k in checked and checked[k]!=v['value']:raise ValueError('CONFLICT')
            checked[k]=v['value']
        if checked!=dict(a.values):raise ValueError('VALUE_COVERAGE')
        return Rail(name,'MATCH',observed=a.accepted,values=tuple(sorted(checked.items())),bytes_charged=charged,attempts=count)
    except Exception as e:return Rail(name,'FIRST_OR_CONTRACT_HOLD:'+type(e).__name__,observed=a.accepted,bytes_charged=charged,attempts=count)

def assess(ctx,local_pin,original,parts,rails,policies,w,root,binding,alternates=None,*,limits=Limits(),first=p.v.examine,second=secondary):
    primary=c.local(ctx,local_pin,original,parts);reports=[];faults=[];found={};pol={};candidate=None;scopes=();semantic='NOT_EVALUATED';policy='HOLD_POLICY'
    def hold(reason):return Result('HOLD',g.Report(primary,p.Outcome(reason=reason),'HOLD_EVIDENCE',dependency_hold=tuple(sorted(ctx.nodes)) if type(ctx) is p.Context else ()),tuple(reports),tuple(faults)+(('global',reason),))
    try:
        profile=p.profile(ctx);n=len(ctx.nodes)
        if type(limits) is not Limits or any(type(x) is not int or x<0 for x in vars(limits).values()) or limits.carrier_bytes>h.B.bytes or limits.suffix_bytes>p.v.MAX_SCAN_WORK or limits.candidates>p.v.MAX_CANDIDATES:return hold('LIMIT_PROFILE')
        for m,allowed in ((rails,s.SLOTS),(policies,p.z.POLICY_RAILS)):
            if type(m) is not dict or set(m)-set(allowed):return hold('RAIL_SET')
        inv=p.unpack(w,ctx.inventory,'d9-inventory');g.shape(inv,'profile subject revision catalog records')
        if (inv['profile'],inv['subject'],inv['revision'],inv['catalog'])!=(ctx.profile,list(ctx.subject),ctx.revision,ctx.catalog):return hold('INVENTORY_CONTEXT')
        records=inv['records']
        if type(records) is not list or not n<=len(records)<=profile.max_records:return hold('INVENTORY_COUNT')
        for i,r in enumerate(records):
            g.shape(r,'slot kind digest')
            if type(r['slot']) is not int or r['slot']!=i or r['kind']!=('fragment' if i<n else 'relation') or not s.digest(r['digest']):return hold('INVENTORY_ROW')
        def collect(m,rs,out):
            conflicted=set()
            for name,raw in sorted(m.items()):
                q=one(name,raw,rs,limits,first,second);reports.append(q)
                if q.status!='MATCH':faults.append((name,q.status));continue
                for k,v in q.values:
                    if k in out and out[k]!=v:conflicted.add(k)
                    out[k]=v
            for k in conflicted:out.pop(k,None);faults.append(('record',k,'CONFLICT'))
        collect(rails,records,found)
        if len(found)==len(records):
            try:
                vals=[found[i] for i in range(len(records))];p.validate_values(ctx.nodes,vals);t=p.catalog(ctx,vals)
                if g.sha(t)!=ctx.catalog:raise ValueError('CATALOG_PIN')
                candidate=t
            except Exception as e:faults.append(('catalog',type(e).__name__))
        try:
            x=p.unpack(binding,ctx.binding,'d9-binding');g.shape(x,'profile subject revision catalog inventory directory purpose provider')
            if (x['profile'],x['subject'],x['revision'],x['catalog'],x['inventory'],x['purpose'],x['provider'])!=(ctx.profile,list(ctx.subject),ctx.revision,ctx.catalog,ctx.inventory,'scope-evidence-only','fixture-only'):raise ValueError('BINDING_CONTEXT')
            di=p.unpack(root,x['directory'],'d9-directory');g.shape(di,'profile catalog inventory nodes')
            if (di['profile'],di['catalog'],di['inventory'])!=(ctx.profile,ctx.catalog,ctx.inventory):raise ValueError('DIRECTORY_CONTEXT')
            directory=di['nodes'];p.normalized(ctx.nodes,records,directory,{}, {},ctx.catalog,ctx.inventory)
            collect(policies,[{'slot':i,'kind':'policy','digest':r['digest']} for i,r in enumerate(directory)],pol)
            facts=p.normalized(ctx.nodes,records,directory,found,pol,ctx.catalog,ctx.inventory);claims=p.produce(facts)
            if not verify_claim(facts,claims):raise ValueError('SEMANTIC')
            scopes=tuple((node,claims[node]) for node in ctx.nodes);semantic='MATCH';policy='POLICY_COMPLETE' if len(pol)==n else 'POLICY_PARTIAL'
        except Exception as e:faults.append(('policy',type(e).__name__))
        structural=p.Outcome('EXACT_CANDIDATE' if candidate is not None else 'HOLD_INCOMPLETE',policy,candidate,scopes,semantic,scans=len(reports))
        # Separate cargo evidence derived directly from agreed records, not discarded carrier reports.
        try:
            g.bounded_map(ctx,parts);alts=g.bounded_map(ctx,{} if alternates is None else alternates);vals=None
            for raw in (original,candidate):
                try:vals=g.catalog_values(ctx,raw,ctx.catalog);break
                except Exception:pass
            anchors={v['id']:v['envelope_digest'] for v in vals[:n]} if vals is not None else {ctx.nodes[k]:v['envelope_digest'] for k,v in found.items() if k<n and type(v) is dict and set(v)=={'id','envelope_digest'} and v['id']==ctx.nodes[k] and s.digest(v['envelope_digest'])}
            states=[];recovered=[];failed=set()
            for node in ctx.nodes:
                pin=anchors.get(node)
                if pin is None:states.append((node,'UNKNOWN'));failed.add(node);continue
                if g.try_read(parts.get(node),pin,node) is not None:states.append((node,'INTACT'));continue
                failed.add(node);alt=d.recover_alternate(alts.get(node),pin,node)
                if alt is not None and g.sha(d.shard(node,alt))==pin:states.append((node,'RECOVERY_CANDIDATE'));recovered.append((node,alt))
                else:states.append((node,'MISSING' if node not in parts else 'FRACTURED'))
            holds=set(ctx.nodes) if vals is None else h.closure(set(ctx.nodes),set(map(tuple,vals[n:])),failed)
            report=g.Report(primary,structural,'COMPLETE_CATALOG' if vals is not None else 'PARTIAL_DESCRIPTOR_ONLY',tuple(states),tuple(recovered),tuple(sorted(holds)))
            if not c.cargo_claim(ctx,original,candidate,found,parts,alternates,report):raise ValueError('CARGO_CROSSCHECK')
        except Exception as e:
            faults.append(('cargo',type(e).__name__));report=g.Report(primary,structural,'HOLD_EVIDENCE',dependency_hold=tuple(sorted(ctx.nodes)))
        return Result('LOCALIZED_HOLD' if faults else 'EVALUATED',report,tuple(reports),tuple(faults))
    except Exception as e:return hold(type(e).__name__)
