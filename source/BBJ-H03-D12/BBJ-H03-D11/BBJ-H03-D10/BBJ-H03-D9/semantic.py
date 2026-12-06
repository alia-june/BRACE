"""Separate scope evaluation algorithm; shares the normalized evidence boundary.
No reliance on the producing instrument's traversal or output claims.
"""
def expected(f):
    valid=dict(f.policies); n=len(f.nodes); masks=[1<<i for i in range(n)]
    for i,node in enumerate(f.nodes):
        for _,source,_ in valid.get(node,()): masks[i]|=1<<f.nodes.index(source)
    # Warshall transitive closure over known incoming edges.
    for k in range(n):
        for i in range(n):
            if masks[i]&(1<<k): masks[i]|=masks[k]
    out={}
    for i,target in enumerate(f.nodes):
        members=[j for j in range(n) if masks[i]&(1<<j)]
        missing_policy=tuple(sorted(f.nodes[j] for j in members if f.nodes[j] not in valid))
        need=set(members).union(*(set(f.incoming[j]) for j in members))
        missing=tuple(sorted(need-set(f.present))); invalid=tuple(sorted(need&set(f.invalid)))
        status=('HOLD_POLICY_SCOPE' if missing_policy else 'HOLD_RECORD_IDENTITY' if invalid else 'HOLD_SCOPE' if missing else 'SCOPED_STRUCTURAL_EVIDENCE_ONLY')
        out[target]=(status,tuple(sorted(need)),missing,missing_policy,invalid)
    return out

def verify_claim(f,claims):
    from profiles import z
    if type(claims) is not dict or set(claims)!=set(f.nodes): return False
    for node,expect in expected(f).items():
        x=claims[node]
        if type(x) is not z.Scope: return False
        actual=(x.status,x.required,x.missing_records,x.missing_policy,x.invalid_records)
        if any(type(a) is not tuple for a in actual[1:]) or any(type(k) is not int for a in (x.required,x.missing_records,x.invalid_records) for k in a) or any(type(k) is not str for k in x.missing_policy): return False
        if actual!=expect:return False
    return True
