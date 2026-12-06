"""BBJ integrated research profile; never executes/materializes cargo or grants authority."""
import base64, hashlib, json, binascii, re
from dataclasses import dataclass
from collections import defaultdict, deque

class Hold(Exception):
    pass
@dataclass(frozen=True)
class Budget:
    bytes: int = 262144
    depth: int = 32
    blocks: int = 512
    cargo: int = 65536
    edges: int = 2048
    reports: int = 16
    nodes: int = 20000
B=Budget()
def require(x, reason):
    if not x: raise Hold(reason)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def dump(x): return json.dumps(x, ensure_ascii=True, separators=(',',':'), allow_nan=False).encode('ascii')
def pairs(p):
    d={}
    for k,v in p:
        require(k not in d,'DUPLICATE_KEY'); d[k]=v
    return d
def reject_number(x): raise Hold('NUMBER_PROFILE')
def integer(x):
    require(len(x)<=10,'INTEGER_BOUND'); return int(x)
def parse(raw,b=B):
    require(type(raw) is bytes and len(raw)<=b.bytes,'BYTE_BUDGET')
    # Bound nesting before invoking the parser; ignore brackets inside strings.
    stack=[]; quoted=False; escaped=False
    for c in raw:
        if quoted:
            if escaped: escaped=False
            elif c==92: escaped=True
            elif c==34: quoted=False
        elif c==34: quoted=True
        elif c in (91,123):
            stack.append(c); require(len(stack)<=b.depth,'DEPTH_BUDGET')
        elif c in (93,125):
            require(bool(stack) and stack.pop()=={93:91,125:123}[c],'FRAMING')
    require(not quoted and not stack,'FRAMING')
    try: x=json.loads(raw.decode('utf-8','strict'),object_pairs_hook=pairs,parse_constant=reject_number,parse_float=reject_number,parse_int=integer)
    except (ValueError,UnicodeError,RecursionError) as e: raise Hold('JSON_INVALID') from e
    todo=[x]; n=0
    while todo:
        v=todo.pop(); n+=1; require(n<=b.nodes,'NODE_BUDGET')
        if type(v) is str: require(not any(0xd800<=ord(c)<=0xdfff for c in v),'SURROGATE')
        elif type(v) is dict: todo.extend(v.keys()); todo.extend(v.values())
        elif type(v) is list: todo.extend(v)
    return x
def shape(x,keys): require(type(x) is dict and set(x)==set(keys.split()),'SHAPE')
def seq(x,limit): require(type(x) is list and len(x)<=limit,'SEQUENCE_BUDGET'); return x
def string(x): require(type(x) is str and 0<len(x)<=4096,'IDENTIFIER'); return x
def ident(x):
    shape(x,'qualifier normal'); return (string(x['qualifier']),string(x['normal']))
def transcribe(raw): return {'codec':'base64-fixture','length':len(raw),'digest':sha(raw),'text':base64.b64encode(raw).decode('ascii')}
def cargo(x,b=B):
    shape(x,'codec length digest text'); require(x['codec']=='base64-fixture','TRANSCRIPTION_ONLY')
    require(type(x['length']) is int and 0<=x['length']<=b.cargo,'CARGO_BUDGET')
    t=x['text']; require(type(t) is str and len(t)==4*((x['length']+2)//3),'CARGO_LENGTH')
    try: raw=base64.b64decode(t,validate=True)
    except (ValueError,binascii.Error): raise Hold('CARGO_ENCODING')
    require(base64.b64encode(raw).decode('ascii')==t,'NONCANONICAL_TRANSCRIPTION')
    require(len(raw)==x['length'] and sha(raw)==x['digest'],'CARGO_INTEGRITY'); return raw

def closure(nodes,edges,failed):
    downstream=defaultdict(set)
    for a,b in edges: downstream[a].add(b)
    seen=set(failed); q=deque(failed)
    while q:
        for z in downstream[q.popleft()]:
            if z not in seen: seen.add(z); q.append(z)
    return seen

def acyclic(nodes,edges):
    adj=defaultdict(set); degree={n:0 for n in nodes}
    for a,b in edges:
        if b not in adj[a]: adj[a].add(b); degree[b]+=1
    q=deque(n for n,d in degree.items() if d==0); count=0
    while q:
        a=q.popleft(); count+=1
        for b in adj[a]:
            degree[b]-=1
            if not degree[b]: q.append(b)
    return count==len(nodes)

# Receiver-owned fixture policy, not declarations received from cargo.
REG={'data':('VALID','FRACTURED'),'logic':('VALID','UNBOUND'),'execution':('GUARD_OBSERVED','DENIED')}
REQUIRED={'data-A':'data','logic-B':'logic','execution-C':'execution'}
CONTRACT='BBJ-RESEARCH-1'

def lattice(raw,expected,scope,b=B):
    require(sha(raw)==expected,'EXTERNAL_DIGEST_MISMATCH')
    obj=parse(raw,b); shape(obj,'profile scope revision blocks'); require(obj['profile']==CONTRACT and obj['scope']==scope,'SCOPE_PROFILE'); string(obj['revision'])
    blocks=seq(obj['blocks'],b.blocks); require(bool(blocks),'NO_BLOCKS')
    seen=set(); payloads={}; normal=False; terminals=0; records=None
    for i,block in enumerate(blocks):
        shape(block,'id role body'); k=ident(block['id']); require(k not in seen,'ID_COLLISION'); seen.add(k)
        role=block['role']; require(type(role) is str,'ROLE')
        if role=='reserved':
            require(not normal,'RESERVED_POSITION'); shape(block['body'],'sentinel'); require(block['body']['sentinel']=='RESERVED','RESERVED_SENTINEL')
        elif role=='cargo':
            normal=True; payloads[k]=cargo(block['body'],b)
        elif role=='terminal':
            normal=True; terminals+=1; require(i==len(blocks)-1,'TERMINAL_POSITION'); records=block['body']
        else: raise Hold('UNKNOWN_ROLE')
    require(terminals==1,'TERMINAL_REQUIRED'); shape(records,'references assurance')
    refs=set(); edges=set(); nodes=set(payloads)
    for r in seq(records['references'],b.edges):
        shape(r,'id source target relation'); rid=string(r['id']); require(rid not in refs,'REFERENCE_DUPLICATE'); refs.add(rid)
        a,z=ident(r['source']),ident(r['target']); require(a in nodes and z in nodes,'REFERENCE_UNBOUND'); require(r['relation']=='fixture-link','RELATION_UNKNOWN')
    for e in seq(records['assurance'],b.edges):
        shape(e,'source target'); a,z=ident(e['source']),ident(e['target']); require(a in nodes and z in nodes,'DEPENDENCY_UNBOUND'); require((a,z) not in edges,'DEPENDENCY_DUPLICATE'); edges.add((a,z))
    require(acyclic(nodes,edges),'ASSURANCE_CYCLE')
    return obj,payloads

def evidence_envelope(raw,scope):
    return dump({'profile':CONTRACT,'scope':scope,'revision':'e1','blocks':[{'id':{'qualifier':scope,'normal':'payload'},'role':'cargo','body':transcribe(raw)},{'id':{'qualifier':scope,'normal':'last'},'role':'terminal','body':{'references':[],'assurance':[]}}]})

def reports_check(raw_reports,subject,b=B):
    seen=set(); issues=[]; retained=[]
    for raw in seq(raw_reports,b.reports):
        # Report framing is checked, not authenticated by its self-computed digest.
        _, payloads=lattice(raw,sha(raw),'report',b); require(len(payloads)==1,'REPORT_CARGO_COUNT')
        r=parse(next(iter(payloads.values())),b); retained.append(r); shape(r,'validator domain status subject contract'); ident_=string(r['validator']); domain=string(r['domain']); state=string(r['status'])
        if ident_ not in REQUIRED or REQUIRED[ident_]!=domain: issues.append('VALIDATOR_BINDING'); continue
        if ident_ in seen: issues.append('REPORT_DUPLICATE_OR_CONFLICT')
        seen.add(ident_)
        if r['subject']!=subject or r['contract']!=CONTRACT: issues.append('REPORT_SUBJECT')
        if state not in REG[domain]: issues.append('UNKNOWN_SENTINEL')
        elif state!=REG[domain][0]: issues.append('SENTINEL_NONPASS')
    if seen!=set(REQUIRED): issues.append('REPORT_MISSING')
    return sorted(set(issues)),retained

def primary(raw,expected_outer,expected_inner,raw_reports,b=B):
    # No executor or materializer exists in this research implementation.
    result={'primary':'HOLD','data':'UNVERIFIED','logic':'UNVERIFIED','execution':'DENIED','authority':False,'production':'LOCKED','effects':0,'issues':[]}
    try:
        outer,op=lattice(raw,expected_outer,'outer',b)
        require(len(op)==1,'OUTER_CARGO_COUNT')
        inner_raw=next(iter(op.values())) # explicitly admitted fixture role only
        require(len(inner_raw)<=b.bytes,'INNER_BUDGET')
        inner,ip=lattice(inner_raw,expected_inner,'inner',b)
        result['data']='VALID_FIXTURE'; result['logic']='STRUCTURE_FIXTURE_VALID'
        subject={'outer':sha(raw),'inner':sha(inner_raw),'revision':inner['revision']}
        issues,retained=reports_check(raw_reports,subject,b); result['issues']=issues; result['reports']=retained
        if not issues: result['primary']='EVIDENCE_PASS_ONLY'
    except Hold as e: result['issues'].append(str(e))
    return result

def witness(raw,expected,b=B):
    # Independent evidence-domain check, never feeds back into primary().
    r={'witness':'HOLD','data':'UNVERIFIED','logic':'UNVERIFIED','execution':'DENIED','authority':False,'primary_control':False}
    try:
        require(sha(raw)==expected,'WITNESS_ANCHOR_MISMATCH')
        _, payloads=lattice(raw,expected,'witness',b); require(len(payloads)==1,'WITNESS_CARGO_COUNT')
        data=next(iter(payloads.values())); r['data']='VALID_FIXTURE'
        ev=parse(data,b); shape(ev,'subject primary production authority effects'); require(type(ev['subject']) is str and re.fullmatch('[0-9a-f]{64}',ev['subject']) is not None,'WITNESS_SUBJECT')
        require(ev['primary'] in ('HOLD','EVIDENCE_PASS_ONLY') and ev['production']=='LOCKED' and ev['authority'] is False and type(ev['effects']) is int and ev['effects']==0,'WITNESS_LOGIC')
        r.update(witness='OBSERVED_FIXTURE_ONLY',logic='VALID_FIXTURE')
    except Hold as e: r['issue']=str(e)
    return r
