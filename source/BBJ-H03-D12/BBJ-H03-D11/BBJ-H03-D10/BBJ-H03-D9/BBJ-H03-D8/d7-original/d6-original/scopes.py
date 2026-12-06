"""D6 external review fixture: fragmented dependency policy, no operational admission."""
import h01 as h, damage as d, distributed as s, salvage as v
from dataclasses import dataclass
POLICY_SCOPE='dependency-directory-d6'
POLICY_RAILS=tuple('policy-'+n for n in s.SLOTS)
ERRORS=(h.Hold,TypeError,ValueError,KeyError,AttributeError,IndexError)

def make_policy(t,w,edges):
    records={}; directory=[]
    for i,node in enumerate(d.IDS):
        incoming=[{'slot':j+4,'source':a,'target':b} for j,(a,b) in enumerate(edges) if b==node]
        value={'node':node,'catalog':h.sha(t),'inventory':h.sha(w),'incoming':incoming}
        records[i]=s.record(i,'policy',value)
        directory.append({'slot':i,'node':node,'digest':h.sha(records[i]),'incoming_slots':[e['slot'] for e in incoming]})
    root=h.evidence_envelope(h.dump({'catalog':h.sha(t),'inventory':h.sha(w),'nodes':directory}),POLICY_SCOPE)
    return root,records

def read_directory(root,pin,inv,wpin,catalog):
    h.require(type(root) is bytes and len(root)<=h.B.bytes and s.digest(pin),'DIRECTORY_UNVERIFIED')
    x=h.parse(s.read_one(root,pin,POLICY_SCOPE)); h.shape(x,'catalog inventory nodes')
    h.require(x['catalog']==catalog and x['inventory']==wpin,'DIRECTORY_BINDING')
    nodes=h.seq(x['nodes'],4); h.require(len(nodes)==4,'DIRECTORY_NODE_COUNT'); partition=[]
    for i,n in enumerate(nodes):
        h.shape(n,'slot node digest incoming_slots'); h.require(type(n['slot']) is int and n['slot']==i and n['node']==d.IDS[i] and s.digest(n['digest']),'DIRECTORY_IDENTITY')
        slots=h.seq(n['incoming_slots'],s.MAX_RECORDS); h.require(all(type(k) is int and 4<=k<len(inv['records']) for k in slots),'DIRECTORY_SLOT'); h.require(slots==sorted(set(slots)),'DIRECTORY_DUPLICATE_ORDER'); partition+=slots
    h.require(sorted(partition)==list(range(4,len(inv['records']))),'DIRECTORY_PARTITION')
    return nodes

def scan_policy(carriers,nodes):
    h.require(type(carriers) is dict and set(carriers)<=set(POLICY_RAILS),'POLICY_CARRIER_SET')
    h.require(all(type(b) is bytes for b in carriers.values()) and sum(map(len,carriers.values()))<=s.MAX_CARRIER_BYTES,'POLICY_CARRIER_BUDGET')
    inventory=[{'slot':n['slot'],'kind':'policy','digest':n['digest']} for n in nodes]; found={}; reports=[]
    for name,raw in carriers.items():
        report,values=v.examine(name,raw,inventory); reports.append(report)
        for i,value in values.items():
            h.require(i not in found or found[i]==value,'POLICY_CONFLICT'); found[i]=value
    return found,reports

@dataclass(frozen=True)
class Scope:
    status:str
    required:tuple=()
    missing_records:tuple=()
    missing_policy:tuple=()
    invalid_records:tuple=()
@dataclass(frozen=True)
class Review:
    full_status:str
    policy_status:str
    scopes:dict
    accepted:tuple=()
    policy_accepted:tuple=()
    policy_reports:tuple=()
    authority:bool=False
    effects:int=0
    original_released:bool=False

def assess(carriers,policies,w,wpin,catalog,root,pin):
    full=v.recover(carriers,w,wpin,catalog)
    def held(state): return Review(full.status,state,{n:Scope('HOLD_'+state) for n in d.IDS},full.accepted)
    if full.status not in ('EXACT_CANDIDATE','HOLD_INCOMPLETE'): return held('EVIDENCE')
    try:
        inv=s.inventory(w,wpin); nodes=read_directory(root,pin,inv,wpin,catalog)
        found,reports=scan_policy(policies,nodes); valid={}; owner={k:n['node'] for n in nodes for k in n['incoming_slots']}
        for i,value in found.items():
            h.shape(value,'node catalog inventory incoming'); n=nodes[i]; h.require(value['node']==n['node'] and value['catalog']==catalog and value['inventory']==wpin,'POLICY_SUBJECT')
            edges=h.seq(value['incoming'],s.MAX_RECORDS); slots=[]; pairs=set()
            for e in edges:
                h.shape(e,'slot source target'); k,a,b=e['slot'],e['source'],e['target']
                h.require(type(k) is int and k in n['incoming_slots'] and type(a) is str and a in d.IDS and b==n['node'] and a!=b and (a,b) not in pairs,'POLICY_EDGE')
                h.require(h.sha(s.record(k,'relation',[a,b]))==inv['records'][k]['digest'],'POLICY_RELATION_BINDING'); slots.append(k); pairs.add((a,b))
            h.require(slots==n['incoming_slots'],'POLICY_COMPLETENESS'); valid[n['node']]=tuple((e['slot'],e['source'],e['target']) for e in edges)
        h.require(h.acyclic(set(d.IDS),[(a,b) for es in valid.values() for _,a,b in es]),'POLICY_CYCLE')
        observed={}
        for name,raw in carriers.items():
            _,values=v.examine(name,raw,inv['records'])
            for k,value in values.items():
                h.require(k not in observed or observed[k]==value,'RECORD_CONFLICT'); observed[k]=value
        h.require(set(observed)==set(full.accepted),'REEXAMINATION_MISMATCH')
        invalid=set()
        for k,value in observed.items():
            if k<4:
                if type(value) is not dict or set(value)!= {'id','envelope_digest'} or value['id']!=d.IDS[k] or not s.digest(value['envelope_digest']): invalid.add(k)
            else:
                h.require(type(value) is list and len(value)==2 and all(type(a) is str and a in d.IDS for a in value) and value[0]!=value[1] and value[1]==owner[k],'OBSERVED_RELATION_CONFLICT')
        results={}
        for target in d.IDS:
            pending=[target]; visited=set(); missing_policy=set(); need=set()
            while pending:
                n=pending.pop()
                if n in visited: continue
                visited.add(n); need.add(d.IDS.index(n)); need.update(nodes[d.IDS.index(n)]['incoming_slots'])
                if n not in valid: missing_policy.add(n); continue
                pending.extend(a for _,a,_ in valid[n])
            missing=need-set(observed); bad=need&invalid
            status='HOLD_POLICY_SCOPE' if missing_policy else 'HOLD_RECORD_IDENTITY' if bad else 'HOLD_SCOPE' if missing else 'SCOPED_STRUCTURAL_EVIDENCE_ONLY'
            results[target]=Scope(status,tuple(sorted(need)),tuple(sorted(missing)),tuple(sorted(missing_policy)),tuple(sorted(bad)))
        return Review(full.status,'POLICY_COMPLETE' if len(valid)==4 else 'POLICY_PARTIAL',results,full.accepted,tuple(sorted(found)),tuple(reports))
    except ERRORS: return held('POLICY')

def make_carriers(records,plan,rails):
    return {n:s.make_carrier(n,{k:b for k,b in records.items() if n in plan[k]}) for n in rails}
