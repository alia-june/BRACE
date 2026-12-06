"""D7 research adapter. External pins are trusted fixture inputs, not a trust provider.
No key issuance, authorization, recovery writes, network or cargo execution.
"""
from dataclasses import dataclass
import pathlib, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent/'d6-original'))
import h01 as h, damage as d, distributed as s, salvage as v, scopes as z
SCOPE='bbj-d7-trust-binding'
CONTRACT='BBJ-D7-FIXTURE-1'
PURPOSE='scoped-structural-evidence'
PROVIDER='fortress-fixture-only'
@dataclass(frozen=True)
class Expected:
    # Provisioned by the receiver outside input cargo. Not authenticated by this module.
    qualifier:str
    normal:str
    revision:str
    catalog:str
    inventory:str
    binding:str|None
    provider:str=PROVIDER
    contract:str=CONTRACT
    purpose:str=PURPOSE

def binding_payload(subject,revision,catalog,inventory,directory):
    return {'provider':PROVIDER,'contract':CONTRACT,'purpose':PURPOSE,
            'subject':{'qualifier':subject[0],'normal':subject[1]},'revision':revision,
            'catalog':catalog,'inventory':inventory,'directory':directory}

def pack(payload): return h.evidence_envelope(h.dump(payload),SCOPE)

def fixture_issue(subject,revision,t,w,root):
    """Offline fixture issuance oracle; needs complete known catalog. Not Fortress."""
    h.ident({'qualifier':subject[0],'normal':subject[1]}); h.require(revision=='r1','FIXTURE_REVISION')
    d.read_catalog(t); inv=s.inventory(w,h.sha(w)); h.require(inv['catalog']==h.sha(t),'INVENTORY_CATALOG')
    body=h.parse(t)['blocks'][-1]['body']; records=[('fragment',x) for x in body['fragments']]+[('relation',x) for x in body['relations']]
    h.require(len(records)==len(inv['records']),'INVENTORY_COUNT')
    for i,(kind,value) in enumerate(records):
        h.require(inv['records'][i]['digest']==h.sha(s.record(i,kind,value)),'INVENTORY_CONTENT')
    expected,_=z.make_policy(t,w,body['relations'])
    h.require(type(root) is bytes and root==expected,'DIRECTORY_SEMANTICS')
    return pack(binding_payload(subject,revision,h.sha(t),h.sha(w),h.sha(root)))

def verify(raw,ctx,root):
    h.require(type(ctx) is Expected,'RECEIVER_CONTEXT')
    h.require(all(s.digest(p) for p in (ctx.catalog,ctx.inventory,ctx.binding)),'ANCHOR_UNAVAILABLE')
    h.require(type(raw) is bytes and len(raw)<=h.B.bytes,'BINDING_BUDGET')
    h.require(type(root) is bytes and len(root)<=h.B.bytes,'DIRECTORY_BUDGET')
    x=h.parse(s.read_one(raw,ctx.binding,SCOPE)); h.shape(x,'provider contract purpose subject revision catalog inventory directory')
    h.require(h.ident(x['subject'])==(ctx.qualifier,ctx.normal),'SUBJECT_BINDING')
    h.require(x['revision']==ctx.revision=='r1','REVISION_BINDING')
    h.require(x['provider']==ctx.provider==PROVIDER and x['contract']==ctx.contract==CONTRACT and x['purpose']==ctx.purpose==PURPOSE,'CONTRACT_BINDING')
    h.require(x['catalog']==ctx.catalog and x['inventory']==ctx.inventory,'BASE_BINDING')
    h.require(s.digest(x['directory']) and h.sha(root)==x['directory'],'DIRECTORY_BINDING')
    # Exact envelope grammar for this profile only. No universal BBJ wire grammar.
    h.require(raw==pack(x),'BINDING_ENCLOSURE')
    return x['directory']

@dataclass(frozen=True)
class Result:
    full_status:str
    trust_status:str
    scopes:dict
    data_sentinel:str
    logic_sentinel:str
    reason:str=''
    execution_sentinel:str='DENIED'
    authority:bool=False
    effects:int=0
    original_released:bool=False

def assess(carriers,policies,w,root,binding,ctx):
    # Full candidate path relies only on receiver-owned base anchors, not the policy binding.
    if type(ctx) is not Expected or not all(s.digest(p) for p in (ctx.catalog,ctx.inventory)):
        return Result('HOLD_INVENTORY','HOLD_TRUST',{n:z.Scope('HOLD_TRUST') for n in d.IDS},'UNVERIFIED','UNVERIFIED','BASE_ANCHORS')
    try:
        pin=verify(binding,ctx,root)
    except z.ERRORS as e:
        full=v.recover(carriers,w,ctx.inventory,ctx.catalog)
        return Result(full.status,'HOLD_TRUST',{n:z.Scope('HOLD_TRUST') for n in d.IDS},'UNVERIFIED','UNVERIFIED',str(e))
    review=z.assess(carriers,policies,w,ctx.inventory,ctx.catalog,root,pin)
    return Result(review.full_status,'BOUND_FIXTURE_ONLY',review.scopes,'BOUND_BYTES_VERIFIED','CONTEXT_BOUND_FIXTURE_ONLY',review.policy_status)
