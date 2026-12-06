"""D4 research: bounded set-cover placement, no permission or effects."""
from itertools import combinations
MAX_RAILS=8

def subsets(items):
    items=tuple(items)
    if not 1<=len(items)<=MAX_RAILS or len(set(items))!=len(items): raise ValueError('RAIL_BOUND')
    return [frozenset(c) for k in range(len(items)+1) for c in combinations(items,k)]

def minimal_holders(rails, failures):
    rails=tuple(rails); options=subsets(rails); universe=frozenset(rails)
    failures=tuple(frozenset(f) for f in failures)
    if not failures or len(failures)>256 or any(not f<=universe for f in failures): raise ValueError('FAILURE_MODEL')
    for k in range(1,len(rails)+1):
        choices=[s for s in options if len(s)==k and all(s-f for f in failures)]
        if choices: return choices
    return []

def place(rails, record_sizes, failures_by_slot):
    # Separability assumption: no capacity or inter-record constraints.
    if not 1<=len(record_sizes)<=16 or set(record_sizes)!=set(failures_by_slot): raise ValueError('RECORD_SET')
    if any(type(v) is not int or not 0<v<=65536 for v in record_sizes.values()): raise ValueError('RECORD_SIZE')
    load=dict.fromkeys(rails,0); plan={}
    for k in sorted(record_sizes,key=lambda k:(-record_sizes[k],k)):
        choices=minimal_holders(rails,failures_by_slot[k])
        if not choices: return None
        # Greedy load tie-break, not claimed globally optimal for balance.
        def score(s):
            new=[load[r]+(record_sizes[k] if r in s else 0) for r in rails]
            return max(new),sum(v*v for v in new),tuple(sorted(s))
        chosen=min(choices,key=score); plan[k]=chosen
        for r in chosen: load[r]+=record_sizes[k]
    return plan

def coverage(plan, failed):
    return frozenset(k for k,holders in plan.items() if holders-failed)

def fixture_layout(profile, slots, rails):
    a,b,c=rails; allr=frozenset(rails)
    if profile=='stripe': return {k:frozenset([rails[k%3]]) for k in slots}
    if profile=='balanced_pair': return {k:allr-{rails[k%3]} for k in slots}
    if profile=='coincident_pair': return {k:frozenset([a,b]) for k in slots}
    if profile=='selective': return {k:allr if k<4 else allr-{rails[k%3]} for k in slots}
    if profile=='triple': return {k:allr for k in slots}
    raise ValueError('PROFILE')
