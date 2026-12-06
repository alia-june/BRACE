"""D8 bounded recovery facade. Research only; no authority, writes or executor.
Existing D7/D6/D3 instruments are reused unchanged. Receiver pins are fixtures.
"""
from dataclasses import dataclass
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent/'d7-original'))
import trust_binding as b
h,d,s,v,z=b.h,b.d,b.s,b.v,b.z

@dataclass(frozen=True)
class Request:
    original:bytes|None
    parts:dict
    structural:dict
    policies:dict
    inventory:bytes|None
    directory:bytes|None
    binding:bytes|None
    alternates:dict

@dataclass(frozen=True)
class Lane:
    status:str
    reason:str=''

@dataclass(frozen=True)
class Report:
    primary:Lane
    structural:Lane
    binding:Lane
    policy:Lane
    cargo:Lane
    scopes:tuple=()
    occurrences:tuple=()
    accepted:tuple=()
    missing:tuple=()
    candidate:bytes|None=None
    intact:tuple=()
    damaged:tuple=()
    unknown:tuple=()
    recovered:tuple=()
    dependent_hold:tuple=()
    alternate_status:Lane=Lane('NOT_EVALUATED')
    execution_sentinel:str='DENIED'
    authority:bool=False
    effects:int=0
    original_released:bool=False
    placement_verified:bool=False
    catalog_anchor_relation:str='UNESTABLISHED'

def bounded(raw):
    return raw is None or type(raw) is bytes and len(raw)<=h.B.bytes

def checked_map(value,keys):
    h.require(type(value) is dict and len(value)<=len(keys),'MAP_BOUND')
    h.require(all(type(k) is str and k in keys and type(x) is bytes and bounded(x) for k,x in value.items()),'MAP_TYPE_OR_BOUND')
    return dict(value)

def fault(e):
    return str(e) if type(e) is h.Hold else 'INSTRUMENT_FAULT:'+type(e).__name__

def safe_result(r):
    h.require(r.authority is False and type(r.effects) is int and r.effects==0 and getattr(r,'original_released',False) is False,'EFFECT_CONTRACT')

def primary(original,parts,local_pin):
    try:
        h.require(bounded(original) and s.digest(local_pin),'PRIMARY_INPUT')
        p=checked_map(parts,d.IDS); result=d.primary(original,p,local_pin)
        h.require(result in ('LOCAL_EVIDENCE_ONLY','HOLD'),'PRIMARY_RESULT')
        return Lane(result)
    except Exception as e: return Lane('HOLD',fault(e))

def assess(req,local_pin,ctx):
    """local_pin belongs to primary; ctx separately provisioned for external review.
    Not a secure configuration store. Caller must not mutate input maps concurrently.
    """
    if type(req) is not Request:
        hold=Lane('HOLD_INPUT','REQUEST_TYPE')
        return Report(hold,hold,hold,hold,hold,unknown=d.IDS)
    p=primary(req.original,req.parts,local_pin)
    structural=Lane('HOLD_INVENTORY'); binding=Lane('HOLD_TRUST'); policy=Lane('HOLD_EVIDENCE'); cargo=Lane('HOLD_CARGO')
    scopes=tuple((n,z.Scope('HOLD_TRUST')) for n in d.IDS)
    candidate=None; full=None; accepted=(); missing=(); occurrences=(); intact=(); damaged=(); unknown=d.IDS; recovered=(); dependent=d.IDS
    alt_status=Lane('NOT_EVALUATED'); valid_base=type(ctx) is b.Expected and s.digest(ctx.catalog) and s.digest(ctx.inventory)
    # Structural lane is independent of policy/binding and primary.
    try:
        h.require(valid_base,'BASE_ANCHORS'); h.require(bounded(req.inventory),'INVENTORY_BOUND')
        rails=checked_map(req.structural,s.SLOTS)
        r=v.recover(rails,req.inventory,ctx.inventory,ctx.catalog)
        safe_result(r); h.require(type(r) is v.Result and r.placement_verified is False,'STRUCTURAL_RESULT')
        h.require(r.status in ('EXACT_CANDIDATE','HOLD_INVENTORY','HOLD_CONFLICT','HOLD_INCOMPLETE','HOLD_RECONSTRUCTION'),'STRUCTURAL_STATUS')
        h.require((r.candidate is not None)==(r.status=='EXACT_CANDIDATE'),'CANDIDATE_STATUS')
        if r.status in ('EXACT_CANDIDATE','HOLD_INCOMPLETE'):
            inv=s.inventory(req.inventory,ctx.inventory); slots=set(range(len(inv['records'])))
            h.require(type(r.accepted) is tuple and type(r.missing) is tuple and all(type(k) is int for k in r.accepted+r.missing),'COVERAGE_TYPE')
            h.require(tuple(sorted(set(r.accepted)))==r.accepted and tuple(sorted(set(r.missing)))==r.missing and set(r.accepted)<=slots and set(r.missing)==slots-set(r.accepted),'COVERAGE_CONTRACT')
            h.require(bool(r.missing)==(r.status=='HOLD_INCOMPLETE'),'COVERAGE_STATUS')
        if r.candidate is not None:
            h.require(bounded(r.candidate) and h.sha(r.candidate)==ctx.catalog,'CANDIDATE_DIGEST'); d.read_catalog(r.candidate)
        full=r; candidate=r.candidate; accepted=r.accepted; missing=r.missing; occurrences=r.carriers; structural=Lane(r.status,r.reason)
    except Exception as e: structural=Lane('HOLD_INSTRUMENT',fault(e))
    # Binding verification does not establish evidence availability or truth.
    try:
        h.require(valid_base,'BASE_ANCHORS'); h.require(bounded(req.binding) and bounded(req.directory),'BINDING_INPUT_BOUND')
        pin=b.verify(req.binding,ctx,req.directory); binding=Lane('BOUND_FIXTURE_ONLY')
    except Exception as e: binding=Lane('HOLD_TRUST',fault(e)); pin=None
    if pin is not None:
        scopes=tuple((n,z.Scope('HOLD_EVIDENCE')) for n in d.IDS)
        try:
            h.require(full is not None and full.status in ('EXACT_CANDIDATE','HOLD_INCOMPLETE'),'STRUCTURAL_EVIDENCE_UNAVAILABLE')
            pr=checked_map(req.policies,z.POLICY_RAILS)
            review=z.assess(rails,pr,req.inventory,ctx.inventory,ctx.catalog,req.directory,pin)
            safe_result(review); h.require(type(review) is z.Review and review.full_status==full.status and review.accepted==full.accepted,'REVIEW_CONSISTENCY')
            h.require(review.policy_status in ('POLICY_COMPLETE','POLICY_PARTIAL','POLICY','EVIDENCE'),'POLICY_STATUS')
            h.require(type(review.scopes) is dict and set(review.scopes)==set(d.IDS),'SCOPE_SET')
            for n,x in review.scopes.items():
                h.require(type(x) is z.Scope and x.status in ('HOLD_POLICY_SCOPE','HOLD_RECORD_IDENTITY','HOLD_SCOPE','SCOPED_STRUCTURAL_EVIDENCE_ONLY','HOLD_POLICY','HOLD_EVIDENCE'),'SCOPE_STATUS')
                if x.status=='SCOPED_STRUCTURAL_EVIDENCE_ONLY':
                    h.require(review.policy_status in ('POLICY_COMPLETE','POLICY_PARTIAL') and d.IDS.index(n) in x.required and set(x.required)<=set(accepted) and not (x.missing_records or x.missing_policy or x.invalid_records),'SCOPE_CONTRACT')
            scopes=tuple((n,review.scopes[n]) for n in d.IDS); policy=Lane(review.policy_status)
        except Exception as e: policy=Lane('HOLD_POLICY',fault(e))
    # Cargo verification uses only a complete, independently pinned catalog.
    # No inference from local scope success to payload availability.
    try:
        h.require(valid_base,'BASE_ANCHORS'); pmap=checked_map(req.parts,d.IDS)
        try: amap=checked_map(req.alternates,d.IDS); alt_status=Lane('INPUT_BOUNDED')
        except Exception as e: amap={}; alt_status=Lane('HOLD_ALTERNATES',fault(e))
        original=req.original if bounded(req.original) else None
        source=original if type(original) is bytes and h.sha(original)==ctx.catalog else candidate
        h.require(source is not None,'COMPLETE_CATALOG_UNAVAILABLE'); anchors,edges=d.read_catalog(source)
        r=d.assess(original,pmap,ctx.catalog,tcopy=candidate,alternates=amap); safe_result(r)
        h.require(type(r) is d.Result and not r.unknown and set(r.intact).isdisjoint(r.damaged) and set(r.intact)|set(r.damaged)==set(d.IDS),'CARGO_RESULT')
        h.require(set(r.recovered)<=set(r.damaged) and set(r.recovered_bytes)==set(r.recovered) and set(r.unrecovered)==set(r.damaged)-set(r.recovered),'ALTERNATE_RESULT')
        observed_intact={n for n in d.IDS if d.attempt(d.read_shard,pmap.get(n),anchors[n],n) is not None}
        h.require(set(r.intact)==observed_intact and set(r.dependent_hold)==h.closure(set(d.IDS),edges,set(r.damaged)),'CARGO_INTEGRITY_CONTRACT')
        for n,raw in r.recovered_bytes.items():
            h.require(type(raw) is bytes and len(raw)<=h.B.cargo and h.sha(d.shard(n,raw))==anchors[n],'ALTERNATE_DIGEST')
        intact=r.intact; damaged=r.damaged; unknown=r.unknown; recovered=tuple(sorted(r.recovered_bytes.items())); dependent=r.dependent_hold
        cargo=Lane('CARGO_EVIDENCE_ONLY' if not r.unrecovered else 'HOLD_CARGO_INCOMPLETE')
    except Exception as e: cargo=Lane('HOLD_CARGO',fault(e))
    relation='UNESTABLISHED' if not valid_base or not s.digest(local_pin) else ('ANCHORS_AGREE' if local_pin==ctx.catalog else 'ANCHORS_DISAGREE')
    return Report(p,structural,binding,policy,cargo,scopes,occurrences,accepted,missing,candidate,intact,damaged,unknown,recovered,dependent,alt_status,catalog_anchor_relation=relation)
