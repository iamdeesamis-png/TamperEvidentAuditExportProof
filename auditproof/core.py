"""Canonical hash-chain audit with explicit count/head truncation anchor."""
import hashlib,json
ZERO="0"*64
SENSITIVE={"password","secret","token","email","phone","address","private_key"}
def canon(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def digest(x): return hashlib.sha256(canon(x).encode()).hexdigest()
def redact(value):
    if isinstance(value,dict): return {k:("[REDACTED]" if k.lower() in SENSITIVE else redact(v)) for k,v in value.items()}
    if isinstance(value,list): return [redact(v) for v in value]
    return value
def append(records,payload):
    if not isinstance(payload,dict): raise ValueError("payload must be object")
    prev=records[-1]["hash"] if records else ZERO
    core={"seq":len(records)+1,"prev":prev,"payload":payload}
    records.append({**core,"hash":digest(core)})
    return records[-1]
def verify(records,expected_count,expected_head):
    if not isinstance(records,list) or len(records)!=expected_count: raise ValueError("truncation/count mismatch")
    prev=ZERO
    for i,r in enumerate(records,1):
        if set(r)!={"seq","prev","payload","hash"} or r["seq"]!=i or r["prev"]!=prev: raise ValueError("reorder/chain mismatch")
        core={k:r[k] for k in ("seq","prev","payload")}
        if digest(core)!=r["hash"]: raise ValueError("tamper detected")
        prev=r["hash"]
    if prev!=expected_head: raise ValueError("head mismatch")
    return {"valid":True,"count":len(records),"head":prev}
def export_bundle(records):
    verify(records,len(records),records[-1]["hash"] if records else ZERO)
    safe=[{**r,"payload":redact(r["payload"])} for r in records]
    # Redaction changes payload bytes; re-chain the export independently.
    out=[]
    for r in safe: append(out,r["payload"])
    return {"format":"SYNTHETIC-AUDIT-EXPORT/1","records":out,"anchor":{"count":len(out),"head":out[-1]["hash"] if out else ZERO},"authenticity":"UNSIGNED_LOCAL_HASH_ONLY"}
def verify_export(bundle):
    if bundle.get("format")!="SYNTHETIC-AUDIT-EXPORT/1" or bundle.get("authenticity")!="UNSIGNED_LOCAL_HASH_ONLY": raise ValueError("invalid export metadata")
    a=bundle.get("anchor",{})
    return verify(bundle.get("records"),a.get("count"),a.get("head"))
