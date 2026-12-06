"""D9 candidate profiles. Fixture trust pins are receiver supplied; no authority or effects."""
from dataclasses import dataclass
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent/'BBJ-H03-D8'))
import recovery as old
h,s,v,d,z,b=old.h,old.s,old.v,old.d,old.z,old.b
@dataclass(frozen=True)
class Profile:
    name:str
    max_nodes:int
    max_records:int
    legacy:bool=False
REG={'BBJ-D9-SMALL-1':Profile('BBJ-D9-SMALL-1',4,16), 'BBJ-D9-WIDE-1':Profile('BBJ-D9-WIDE-1',8,16), 'BBJ-D8-LEGACY':Profile('BBJ-D8-LEGACY',4,16,True)}
@dataclass(frozen=True)
class Context:
    profile:str
    nodes:tuple
    subject:tuple
    revision:str
    catalog:str
    inventory:str
    binding:str
@dataclass(frozen=True)
class Facts:
    nodes:tuple
    incoming:tuple # per node directory slots
    policies:tuple # (node, tuple of (slot,source,target))
    present:tuple
    invalid:tuple
@dataclass(frozen=True)
class Outcome:
    structural:str='HOLD_EVIDENCE'
    policy:str='HOLD_POLICY'
    candidate:bytes|None=None
    scopes:tuple=()
    semantic:str='NOT_EVALUATED'
    reason:str=''
    scans:int=0
    authority:bool=False
    effects:int=0
    execution:str='DENIED'
    original_released:bool=False
    structural_observations:tuple=()
    policy_observations:tuple=()

def profile(ctx):
    h.require(type(ctx) is Context and type(ctx.profile) is str and ctx.profile in REG,'PROFILE_UNKNOWN')
    p=REG[ctx.profile]; n=ctx.nodes
    h.require(type(n) is tuple and 1<=len(n)<=p.max_nodes and all(type(x) is str and 0<len(x)<=64 for x in n) and len(set(n))==len(n),'NODE_PROFILE')
    h.require(not p.legacy or n==d.IDS,'LEGACY_NODES')
    h.require(type(ctx.subject) is tuple and len(ctx.subject)==2,'SUBJECT'); h.ident(dict(zip(('qualifier','normal'),ctx.subject)))
    h.require(type(ctx.revision) is str and 0<len(ctx.revision)<=64 and all(s.digest(x) for x in (ctx.catalog,ctx.inventory,ctx.binding)),'CONTEXT')
    return p

def pack(value,scope): return h.evidence_envelope(h.dump(value),scope)
def unpack(raw,pin,scope):
    h.require(type(raw) is bytes and len(raw)<=h.B.bytes and s.digest(pin),'INPUT_BOUND')
    x=h.parse(s.read_one(raw,pin,scope)); h.require(raw==pack(x,scope),'ENVELOPE_PROFILE'); return x

def catalog(ctx,values):
    n=len(ctx.nodes); return h.dump({'profile':ctx.profile,'scope':'catalog','revision':ctx.revision,'subject':list(ctx.subject),'blocks':[{'role':'reserved','id':'reserved','body':{'sentinel':'RESERVED'}},{'role':'terminal','id':'terminal','body':{'fragments':values[:n],'relations':values[n:]}}]})
def validate_values(nodes,values):
    n=len(nodes); h.require(len(values)>=n,'COUNT'); edges=[]
    for i,x in enumerate(values):
        if i<n:
            h.shape(x,'id envelope_digest'); h.require(x['id']==nodes[i] and s.digest(x['envelope_digest']),'DESCRIPTOR')
        else:
            h.require(type(x) is list and len(x)==2 and all(type(a) is str and a in nodes for a in x) and x[0]!=x[1],'RELATION'); edges.append(tuple(x))
    h.require(len(set(edges))==len(edges) and h.acyclic(set(nodes),edges),'RELATION_GRAPH')

def fixture(nodes,edges,name='BBJ-D9-WIDE-1',revision='r1'):
    ctx=Context(name,tuple(nodes),('D9','fixture'),revision,'0'*64,'0'*64,'0'*64); p=profile(ctx); n=len(nodes)
    values=[{'id':i,'envelope_digest':h.sha(d.shard(i,i.encode()))} for i in nodes]+[list(e) for e in edges]
    h.require(len(values)<=p.max_records,'RECORD_COUNT'); validate_values(nodes,values)
    t=catalog(ctx,values); rr={i:s.record(i,'fragment' if i<n else 'relation',x) for i,x in enumerate(values)}
    w=pack({'profile':name,'subject':list(ctx.subject),'revision':revision,'catalog':h.sha(t),'records':[{'slot':i,'kind':'fragment' if i<n else 'relation','digest':h.sha(raw)} for i,raw in rr.items()]},'d9-inventory')
    directory=[]; pr={}
    for i,node in enumerate(nodes):
        incoming=[{'slot':j+n,'source':a,'target':c} for j,(a,c) in enumerate(edges) if c==node]
        pr[i]=s.record(i,'policy',{'node':node,'catalog':h.sha(t),'inventory':h.sha(w),'incoming':incoming})
        directory.append({'slot':i,'node':node,'digest':h.sha(pr[i]),'incoming_slots':[e['slot'] for e in incoming]})
    root=pack({'profile':name,'catalog':h.sha(t),'inventory':h.sha(w),'nodes':directory},'d9-directory')
    binding=pack({'profile':name,'subject':list(ctx.subject),'revision':revision,'catalog':h.sha(t),'inventory':h.sha(w),'directory':h.sha(root),'purpose':'scope-evidence-only','provider':'fixture-only'},'d9-binding')
    ctx=Context(name,tuple(nodes),ctx.subject,revision,h.sha(t),h.sha(w),h.sha(binding))
    return ctx,t,rr,w,root,pr,binding

def scan(rails,allowed,records):
    h.require(type(rails) is dict and set(rails)<=set(allowed) and all(type(x) is bytes and len(x)<=h.B.bytes for x in rails.values()) and sum(map(len,rails.values()))<=s.MAX_CARRIER_BYTES,'RAIL_BUDGET')
    found={}; reports=[]
    for name,raw in sorted(rails.items()):
        report,values=v.examine(name,raw,records); reports.append(report)
        for k,x in values.items():
            h.require(k not in found or found[k]==x,'RECORD_CONFLICT'); found[k]=x
    return found,tuple(reports)

def normalized(nodes,records,directory,found,policies,catalog_pin,inventory_pin):
    n=len(nodes); h.require(len(directory)==n,'DIRECTORY_COUNT'); owners={}; incoming=[]
    for i,x in enumerate(directory):
        h.shape(x,'slot node digest incoming_slots'); h.require(type(x['slot']) is int and x['slot']==i and x['node']==nodes[i] and s.digest(x['digest']),'DIRECTORY_ID')
        slots=h.seq(x['incoming_slots'],16); h.require(all(type(k) is int and n<=k<len(records) and k not in owners for k in slots) and slots==sorted(set(slots)),'DIRECTORY_PARTITION')
        owners.update((k,nodes[i]) for k in slots); incoming.append(tuple(slots))
    h.require(set(owners)==set(range(n,len(records))),'DIRECTORY_COVERAGE')
    valid=[]; all_edges=[]; invalid=[]
    for i,x in sorted(policies.items()):
        h.shape(x,'node catalog inventory incoming'); node=nodes[i]; h.require(x['node']==node and x['catalog']==catalog_pin and x['inventory']==inventory_pin,'POLICY_BINDING')
        es=[]
        for e in h.seq(x['incoming'],16):
            h.shape(e,'slot source target'); k,a,c=e['slot'],e['source'],e['target']; h.require(type(k) is int and k in incoming[i] and type(a) is str and a in nodes and c==node and a!=c,'POLICY_EDGE')
            h.require(h.sha(s.record(k,'relation',[a,c]))==records[k]['digest'],'POLICY_RELATION'); es.append((k,a,c)); all_edges.append((a,c))
        h.require(tuple(k for k,_,_ in es)==incoming[i],'POLICY_COMPLETE'); valid.append((node,tuple(es)))
    h.require(len(set(all_edges))==len(all_edges) and h.acyclic(set(nodes),all_edges),'POLICY_GRAPH')
    for k,x in found.items():
        if k<n:
            if type(x) is not dict or set(x)!={'id','envelope_digest'} or x['id']!=nodes[k] or not s.digest(x['envelope_digest']): invalid.append(k)
        else: h.require(type(x) is list and len(x)==2 and all(type(a) is str and a in nodes for a in x) and x[0]!=x[1] and x[1]==owners[k],'OBSERVED_RELATION')
    return Facts(tuple(nodes),tuple(incoming),tuple(valid),tuple(sorted(found)),tuple(sorted(invalid)))

def produce(f):
    """Instrument uses traversal; validator in semantic.py uses bounded fixed point."""
    valid=dict(f.policies); out={}
    for target in f.nodes:
        todo=[target]; seen=set(); need=set(); missing_policy=set()
        while todo:
            node=todo.pop()
            if node in seen: continue
            seen.add(node); i=f.nodes.index(node); need.add(i); need.update(f.incoming[i])
            if node not in valid: missing_policy.add(node)
            else: todo.extend(a for _,a,_ in valid[node])
        missing=need-set(f.present); bad=need&set(f.invalid)
        status='HOLD_POLICY_SCOPE' if missing_policy else 'HOLD_RECORD_IDENTITY' if bad else 'HOLD_SCOPE' if missing else 'SCOPED_STRUCTURAL_EVIDENCE_ONLY'
        out[target]=z.Scope(status,tuple(sorted(need)),tuple(sorted(missing)),tuple(sorted(missing_policy)),tuple(sorted(bad)))
    return out

def assess(ctx,rails,policies,w,root,binding,instrument=produce):
    from semantic import verify_claim
    candidate=None; structural='HOLD_EVIDENCE'; scans=0; reports=(); rep=()
    try:
        p=profile(ctx); h.require(not p.legacy,'USE_LEGACY_ADAPTER'); n=len(ctx.nodes)
        inv=unpack(w,ctx.inventory,'d9-inventory'); h.shape(inv,'profile subject revision catalog records'); h.require((inv['profile'],inv['subject'],inv['revision'],inv['catalog'])==(ctx.profile,list(ctx.subject),ctx.revision,ctx.catalog),'INVENTORY_CONTEXT')
        records=h.seq(inv['records'],p.max_records); h.require(len(records)>=n,'INVENTORY_COUNT')
        for i,x in enumerate(records):
            h.shape(x,'slot kind digest'); h.require(type(x['slot']) is int and x['slot']==i and x['kind']==('fragment' if i<n else 'relation') and s.digest(x['digest']),'INVENTORY_RECORD')
        found,reports=scan(rails,s.SLOTS,records); scans+=len(reports); structural='HOLD_INCOMPLETE'
        if len(found)==len(records):
            values=[found[i] for i in range(len(records))]; validate_values(ctx.nodes,values); t=catalog(ctx,values); h.require(h.sha(t)==ctx.catalog,'CATALOG_DIGEST'); candidate=t; structural='EXACT_CANDIDATE'
    except Exception as e: return Outcome(reason=str(e),scans=scans,structural_observations=reports)
    try:
        x=unpack(binding,ctx.binding,'d9-binding'); h.shape(x,'profile subject revision catalog inventory directory purpose provider'); h.require((x['profile'],x['subject'],x['revision'],x['catalog'],x['inventory'],x['purpose'],x['provider'])==(ctx.profile,list(ctx.subject),ctx.revision,ctx.catalog,ctx.inventory,'scope-evidence-only','fixture-only'),'BINDING_CONTEXT')
        di=unpack(root,x['directory'],'d9-directory'); h.shape(di,'profile catalog inventory nodes'); h.require((di['profile'],di['catalog'],di['inventory'])==(ctx.profile,ctx.catalog,ctx.inventory),'DIRECTORY_CONTEXT')
        directory=h.seq(di['nodes'],p.max_nodes); h.require(len(directory)==n,'DIRECTORY_COUNT')
        for i,x in enumerate(directory):
            h.shape(x,'slot node digest incoming_slots'); h.require(type(x['slot']) is int and x['slot']==i and x['node']==ctx.nodes[i] and s.digest(x['digest']),'DIRECTORY_ID')
        policy_records=[{'slot':i,'kind':'policy','digest':x['digest']} for i,x in enumerate(directory)]
        pol,rep=scan(policies,z.POLICY_RAILS,policy_records); scans+=len(rep)
        facts=normalized(ctx.nodes,records,directory,found,pol,ctx.catalog,ctx.inventory)
        claims=instrument(facts); h.require(verify_claim(facts,claims),'SEMANTIC_DISAGREEMENT')
        return Outcome(structural,'POLICY_COMPLETE' if len(pol)==n else 'POLICY_PARTIAL',candidate,tuple((x,claims[x]) for x in ctx.nodes),'MATCH',scans=scans,structural_observations=reports,policy_observations=rep)
    except Exception as e: return Outcome(structural,'HOLD_POLICY',candidate,semantic='HOLD',reason=str(e),scans=scans,structural_observations=reports,policy_observations=rep)

def legacy_check(req,ctx,report):
    """Independently re-observe the original D8 inputs, not its reported scopes."""
    from semantic import verify_claim
    try:
        pin=b.verify(req.binding,ctx,req.directory); inv=s.inventory(req.inventory,ctx.inventory); h.require(inv['catalog']==ctx.catalog,'CATALOG')
        directory=z.read_directory(req.directory,pin,inv,ctx.inventory,ctx.catalog)
        found,_=scan(req.structural,s.SLOTS,inv['records']); pol,_=scan(req.policies,z.POLICY_RAILS,[{'slot':i,'kind':'policy','digest':x['digest']} for i,x in enumerate(directory)])
        facts=normalized(d.IDS,inv['records'],directory,found,pol,ctx.catalog,ctx.inventory)
        return verify_claim(facts,dict(report.scopes))
    except Exception: return False

def guarded_legacy(req,local_pin,ctx):
    from dataclasses import replace
    report=old.assess(req,local_pin,ctx)
    if legacy_check(req,ctx,report): return report
    return replace(report,policy=old.Lane('HOLD_SEMANTIC','INDEPENDENT_SCOPE_UNVERIFIED'),scopes=tuple((n,z.Scope('HOLD_SEMANTIC')) for n in d.IDS))
