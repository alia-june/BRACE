"""D3 bounded forensic candidate scan. No carrier repair, cargo execution or authority."""
import h01 as h
import damage as d
import distributed as s
from dataclasses import dataclass

MARK=b'{"id":'

MAX_CANDIDATES=256
MAX_SLICE=100000
MAX_SCAN_WORK=4*h.B.bytes
@dataclass(frozen=True)
class Occurrence:
    offset:int
    length:int
    digest:str
    slot:int|None
    status:str
    reason:str=''
@dataclass(frozen=True)
class Carrier:
    name:str
    digest:str|None
    framing:str
    scan:str
    occurrences:tuple=()
    reason:str=''
@dataclass(frozen=True)
class Result:
    status:str
    missing:tuple=()
    accepted:tuple=()
    carriers:tuple=()
    candidate:bytes|None=None
    authority:bool=False
    effects:int=0
    placement_verified:bool=False
    original_released:bool=False
    reason:str=''

def slice_object(raw,start,remaining):
    # Do not depend on damaged enclosing quote or bracket state. Each candidate
    # begins at an opening brace, and is independently parsed afterward.
    stack=[]; quoted=False; escaped=False; work=0
    for i in range(start,min(len(raw),start+MAX_SLICE, start+remaining)):
        c=raw[i]; work+=1
        if quoted:
            if escaped: escaped=False
            elif c==92: escaped=True
            elif c==34: quoted=False
        elif c==34: quoted=True
        elif c in (91,123):
            stack.append(c)
            if len(stack)>h.B.depth: return None,work,'DEPTH'
        elif c in (93,125):
            if not stack or stack.pop()!={93:91,125:123}[c]: return None,work,'FRAMING'
            if not stack: return raw[start:i+1],work,''
    return None,work,'SLICE_INCOMPLETE_OR_BOUND'

def examine(name,raw,inventory):
    if type(raw) is not bytes or len(raw)>h.B.bytes:
        return Carrier(name,None,'UNESTABLISHED','HOLD',reason='CARRIER_BOUND'),{}
    digest=h.sha(raw)
    try: s.read_carrier(name,raw); framing='STRUCTURE_ONLY'
    except (h.Hold,TypeError,ValueError,KeyError): framing='FRACTURED'
    found={}; occurrences=[]; pos=0; work=0; count=0
    while True:
        start=raw.find(b'{',pos)
        if start<0: break
        pos=start+1; count+=1
        if count>MAX_CANDIDATES or work>=MAX_SCAN_WORK:
            return Carrier(name,digest,framing,'HOLD',tuple(occurrences),'SCAN_BUDGET'),{}
        block,used,reason=slice_object(raw,start,MAX_SCAN_WORK-work); work+=used
        if work>=MAX_SCAN_WORK:
            return Carrier(name,digest,framing,'HOLD',tuple(occurrences),'SCAN_WORK_BUDGET'),{}
        if block is None:
            occurrences.append(Occurrence(start,used,h.sha(raw[start:start+used]),None,'REJECTED',reason)); continue
        slot=None
        try:
            x=h.parse(block); h.shape(x,'id role body'); q,n=h.ident(x['id'])
            h.require(q==name,'QUALIFIER_BINDING')
            if x['role']!='cargo':
                occurrences.append(Occurrence(start,len(block),h.sha(block),None,'NONCARGO')); continue
            h.require(n.isascii() and n.isdecimal() and len(n)<=2,'SLOT_FORMAT')
            slot=int(n); h.require(str(slot)==n and 0<=slot<len(inventory),'UNKNOWN_RECORD')
            payload=h.cargo(x['body']); value=s.read_record(payload,inventory[slot])
            # Accepted evidence is record content only, never carrier membership.
            if slot in found: h.require(found[slot]==value,'CONFLICTING_VALUE')
            found[slot]=value
            occurrences.append(Occurrence(start,len(block),h.sha(block),slot,'CONTENT_EQUIVALENT'))
        except (h.Hold,TypeError,ValueError,KeyError) as e:
            occurrences.append(Occurrence(start,len(block),h.sha(block),slot,'REJECTED',str(e)))
    return Carrier(name,digest,framing,'COMPLETE',tuple(occurrences)),found

def recover(carriers,witness,anchor,expected_catalog):
    # Require both fixture anchor inputs. This is an external review operation,
    # not a primary admission check, and has no primary state or write handles.
    try:
        inv=s.inventory(witness,anchor)
        h.require(s.digest(expected_catalog) and inv['catalog']==expected_catalog,'CATALOG_ANCHOR_CONFLICT')
        h.require(type(carriers) is dict and set(carriers)<=set(s.SLOTS),'CARRIER_SET')
        h.require(all(type(v) is bytes for v in carriers.values()),'CARRIER_TYPE')
        h.require(sum(map(len,carriers.values()))<=s.MAX_CARRIER_BYTES,'AGGREGATE_BUDGET')
    except (h.Hold,TypeError,ValueError,KeyError) as e:
        return Result('HOLD_INVENTORY',reason=str(e))
    found={}; evidence=[]
    for name in s.SLOTS:
        if name not in carriers: continue
        report,values=examine(name,carriers[name],inv['records']); evidence.append(report)
        for slot,value in values.items():
            if slot in found and found[slot]!=value:
                return Result('HOLD_CONFLICT',carriers=tuple(evidence),reason='CONTENT_CONFLICT')
            found[slot]=value
    missing=tuple(i for i in range(len(inv['records'])) if i not in found); accepted=tuple(sorted(found))
    if missing: return Result('HOLD_INCOMPLETE',missing,accepted,tuple(evidence))
    try:
        candidate=s.rebuild([found[i] for i in range(len(inv['records']))]); d.read_catalog(candidate)
        h.require(h.sha(candidate)==expected_catalog,'COMPOSITE_ANCHOR')
    except (h.Hold,TypeError,ValueError,KeyError) as e:
        return Result('HOLD_RECONSTRUCTION',(),accepted,tuple(evidence),reason=str(e))
    return Result('EXACT_CANDIDATE',(),accepted,tuple(evidence),candidate)
