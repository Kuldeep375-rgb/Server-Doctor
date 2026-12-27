"""Drop request authentication material before state caching and serialization."""
import math

PRIVATE={'agent_token','agent_secret','authorization','token','secret','password',
         'api_key','private_key','enrollment_code','enrolment_code','credentials','fleet_token'}

def scrub(item):
    if isinstance(item,dict):
        return {k:scrub(v) for k,v in item.items() if str(k).lower().replace('-','_') not in PRIVATE}
    if isinstance(item,list):
        return [scrub(x) for x in item]
    return item

def metric(value):
    if type(value) not in (float,int) or not 0<=value<=100 or not math.isfinite(value):
        return None
    return float(value)

def validated_payload(data):
    clean=scrub(data)
    for k in ('cpu_usage','ram_usage','disk_usage'):
        clean[k]=metric(clean.get(k))
    return clean
