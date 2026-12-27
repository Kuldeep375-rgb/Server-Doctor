"""Package 05 telephony/network producers + SD-008 coverage (P0 merge).

Caller owns the connection. No network I/O here; emit() hands committed
events to the existing P0 dispatcher (check_producers.dispatch_check_events)
-- never a second dispatcher. Maintenance passed to checks.record is the
P0 SCOPE mute (fleet/tag/node); producer_muted stays False because these
producers have no producer-specific mute policy. Channel is the configured
per-node channel (node_services), TELEGRAM only as the unconfigured default,
matching app.api.ssl._alert_channel.
"""
import time
from collections import Counter
from app.core import checks, telephony

def migrate(db):
    # check_producers.migrate first: sd_check_events channel/label + claim
    # columns must exist before publish() updates them. Idempotent.
    from app.core import check_producers
    check_producers.migrate(db)
    with db:
        db.execute("""CREATE TABLE IF NOT EXISTS sd05_targets(
            family TEXT NOT NULL, owner TEXT NOT NULL, source TEXT NOT NULL,
            target TEXT NOT NULL, PRIMARY KEY(family,owner,source,target))""")

def reserve(db):
    if db.in_transaction:
        raise RuntimeError("Reserve outside another transaction")
    with db:
        db.execute("BEGIN IMMEDIATE")
        return checks.reserve(db)

def targets(db, family, owner, source):
    return {r[0] for r in db.execute(
        "SELECT target FROM sd05_targets WHERE family=? AND owner=? AND source=?",
        (family,owner,source))}

def watch(db, family, owner, source, target):
    if not owner or not target or len(target)>128 or not target.isprintable():
        raise ValueError("Invalid check identity")
    if family=="network":
        valid=source=="snmp" and target.startswith("iface:") and target[6:].isdigit()
    elif family=="telephony":
        valid=source in ("agent","external") and (
            target in ("rtp","channels","endpoints","churn","db_connections",
                       "db_replication","recordings_disk") or
            (target.startswith(("trunk:","queue:","cert:")) and target.split(":",1)[1]))
    else:
        valid=False
    if not valid:
        raise ValueError("Unsupported check")
    db.execute("INSERT OR IGNORE INTO sd05_targets VALUES(?,?,?,?)",
               (family,owner,source,target))

def pbx(snapshot, profile, results):
    """Unknown does not close an incident. Keep AMI failures separate from call failures."""
    if not profile.get("ami"):
        esl=snapshot.get("esl_reachable")
        return {"esl":"ok" if esl is True else "warning" if esl is False else "unknown"}
    reach=snapshot.get("ami_reachable")
    login=snapshot.get("ami_logged_in")
    if reach is False or (reach is True and login is False):
        return {"ami":"warning"}
    if reach is not True or login is not True:
        return {"ami":"unknown"}
    levels={"ami":"ok"}
    quality=[]
    for item in results:
        key=item["check"]
        if key.startswith("rtp:") or key=="rtp":
            quality.append(item["level"])
        elif key!="ami":
            levels[key]=item["level"] if key not in levels else "unknown"
    if quality:
        levels["rtp"]=next((s for s in ("critical","warning","unknown") if s in quality),"ok")
    return levels

def network(result):
    if result.get("error"):
        return {"device":"warning"}
    if result.get("status") not in ("up","degraded"):
        return {"device":"unknown"}
    # A successful GET with a degraded interface is one interface issue.
    levels={"device":"ok"}
    for row in result.get("interfaces",[]):
        key="iface:"+str(row["index"])
        levels[key]=row.get("level") if key not in levels else "unknown"
    return levels

def config(db,family,owner,source):
    if family=="network" and source=="snmp":
        row=db.execute("SELECT poll_interval_sec FROM network_devices WHERE id=? AND enabled=1",
                       (owner,)).fetchone()
        if row:
            return "network:"+owner,"snmp","device",max(90,3*int(row[0]))
    elif family=="telephony" and source in ("agent","external"):
        row=db.execute("SELECT profile_key FROM telephony_node_profiles WHERE node_id=? AND enabled=1",
                       (owner,)).fetchone()
        if row:
            profile=telephony.get_profile(row[0])
            if not profile:
                raise ValueError("Unrecognized PBX profile")
            if not profile.get("ami") and row[0]!="freeswitch":
                return None
            return owner,source+":"+str(row[0]),"ami" if profile.get("ami") else "esl",180
    return None

def publish(db,family,owner,source,host,rev,started,levels,muted,channel,now=None):
    if db.in_transaction or type(muted) is not bool or not channel:
        raise ValueError("Clean connection, resolved maintenance and channel required")
    actions={}
    with db:
        db.execute("BEGIN IMMEDIATE")
        cfg=config(db,family,owner,source)
        if not cfg:
            return actions
        node,rule,base,ttl=cfg
        end=int(time.time()) if now is None else now
        prior=db.execute("SELECT rev FROM sd_check_cursor WHERE node=? AND condition=?",
                         (node,checks.identity(family,rule,base))).fetchone()
        if prior and prior[0]>=rev:
            return {base:"replay"}
        if not started<=end<started+ttl:
            levels={}
        # Preserve concrete legacy checks as persistent monitored targets.
        # Generic absent sections are not individual targets.
        for key,value in levels.items():
            if family=="telephony" and key!=base and value in ("ok","warning","critical"):
                try:
                    watch(db,family,owner,source,key)
                except ValueError:
                    # Unstable/unsanitized concrete name: skip that
                    # target, never roll back the base observation.
                    continue
        monitored=targets(db,family,owner,source)
        for target in sorted({base}|monitored):
            state={"ok":"healthy","warning":"warning","critical":"critical"}.get(
                levels.get(target),"unknown")
            label=f"{source.upper()} · {target}"
            reason=f"{label} · {state}"
            if base==target and state=="warning":
                reason=f"{label} · monitoring probe failed"
            item=checks.Check(family,node,host,rule,target,rev,started,started+ttl,muted)
            action=checks.record(db,item,(state,reason),now=end)
            actions[target]=action
            if not muted and action in ("WARNING","CRITICAL","RESOLVED"):
                cur=db.execute("""UPDATE sd_check_events SET channel=?,label=?
                    WHERE node=? AND condition=? AND rev=?""",
                    (channel,label,node,checks.identity(family,rule,target),rev))
                if cur.rowcount!=1:
                    raise RuntimeError("Missing check outbox row")
    return actions

def expected(db):
    for family,query,sources in (
        ("network","SELECT id FROM network_devices WHERE enabled=1",("snmp",)),
        ("telephony","SELECT node_id FROM telephony_node_profiles WHERE enabled=1",
         ("agent","external"))):
        for (owner,) in db.execute(query):
            owner=str(owner)
            for source in sources:
                cfg=config(db,family,owner,source)
                if cfg is None:
                    continue
                node,rule,base,_=cfg
                for target in {base}|targets(db,family,owner,source):
                    yield node,family,rule,target

_FAMILY_WORDING = {
    "ssl": "SSL certificate checks are temporarily unavailable.",
    "backup": "Backup checks are temporarily unavailable.",
    "telephony": "Telephony checks are temporarily unavailable.",
    "network": "Network checks are temporarily unavailable.",
    "service": "Service checks are temporarily unavailable.",
    "resource": "CPU, memory and disk measurements are temporarily unavailable.",
    "heartbeat": "CPU, memory and disk measurements are temporarily unavailable.",
    "unsupported profile": "This telephony profile is not supported for monitoring.",
}


def coverage(db,fleet,now,other_checks,blockers,labels=None):
    """Same read transaction as snapshot. Customer wording only in
    gaps (node name included, counts internal in totals/gap_counts).
    Never clear pending, never overwrite the operational rollout gate."""
    if not db.in_transaction:
        raise ValueError("Snapshot transaction required")
    issues=list(blockers)
    totals=Counter()
    gaps=Counter()
    gap_messages=[]
    hosts={n["id"]:n["host"] for n in fleet}
    def add(family,ok,node=None,label=None):
        totals[family]+=1
        if not ok:
            gaps[family]+=1
            name = label or hosts.get(node) or node or "A monitored node"
            if family == "heartbeat":
                state = next((n["state"] for n in fleet if n["id"] == node), "")
                if state == "unreachable":
                    msg = (f"Monitoring limited \u2014 {name} is unreachable. "
                           "CPU, memory and disk measurements are "
                           "temporarily unavailable.")
                elif state == "reporting_late":
                    msg = (f"Monitoring limited \u2014 {name} is reporting "
                           "late. Measurements may be delayed.")
                elif state == "clock_error":
                    msg = (f"Monitoring limited \u2014 {name} has a clock "
                           "error. Check the server time.")
                else:
                    msg = (f"Monitoring limited \u2014 {name} status is "
                           "unknown. Measurements are temporarily unavailable.")
            else:
                msg = (f"Monitoring limited \u2014 {name}. "
                       + _FAMILY_WORDING.get(
                           family, "Some checks are temporarily unavailable."))
            # One customer sentence per unreachable node: resource /
            # service gaps for that node are explained by it.
            if family in ("resource", "service") and any(
                    n["id"] == node and n["state"] == "unreachable"
                    for n in fleet):
                return
            if msg not in gap_messages:
                gap_messages.append(msg)
    for node in fleet:
        add("heartbeat",node["state"] == "online",
            node=node["id"])
    for (profile_key,) in db.execute("SELECT profile_key FROM telephony_node_profiles WHERE enabled=1"):
        profile=telephony.get_profile(profile_key)
        if not profile or (not profile.get("ami") and profile_key!="freeswitch"):
            add("unsupported profile",False)
    configured=list(expected(db))
    cursors={(n,k):(o,f,st) for n,k,o,f,st in db.execute(
        "SELECT node,condition,observed,fresh_until,state FROM sd_check_cursor")}
    for node,family,rule,target in list(other_checks)+configured:
        r=cursors.get((node,checks.identity(family,rule,target)))
        label = (labels or {}).get((node,family,rule,target))
        # Network case owner is network:<device>; display the device.
        display_node = node[len("network:"):] if str(node).startswith("network:") else node
        add(family,r and r[0]<=now<r[1] and r[2] in ("healthy","warning","critical"),
            node=display_node, label=label)
    svc={(n,r,t):(c,st) for n,r,t,c,st in db.execute(
        "SELECT node,rule,target,checked,state FROM sd_service_cursor")}
    for node,rule,name in db.execute("""SELECT node_id,sd_rule_id,service_name
            FROM service_rules WHERE desired_state='keep_running'"""):
        r=svc.get((node,rule,name))
        add("service",node in hosts and r and 0<=now-r[0]<90 and
            r[1] in ("healthy","warning","critical"), node=node)
    _rules=list(db.execute("""SELECT node_id,metric,sd_rule_id
            FROM resource_rules WHERE is_active=1"""))
    _tracker={(n,r,t):o for n,r,t,o in db.execute(
        "SELECT node,rule_id,target,observed_ms FROM sd_rule_tracker")} if _rules else {}
    for scope,metric,rule in _rules:
        # SD-028: GLOBAL is an exact scope match only.
        owners=[n for n,h in hosts.items() if str(scope) == "GLOBAL" or scope in (n,h)]
        target=next((k for k in ("cpu","ram","disk") if k in str(metric).lower()),None)
        if not owners:
            # Exact GLOBAL with an empty fleet has no expected checks.
            # Any other unmatched scope is ONE gap (never one per node):
            # GLOBAL-OLD must not silently apply to the whole fleet.
            if hosts or str(scope) != "GLOBAL":
                add("resource",False,label=str(scope))
        for n in owners:
            r=_tracker.get((n,rule,target))
            add("resource",r is not None and 0<=now-r//1000<90, node=n)
    enabled={(n,checks.identity(f,r,t)) for n,f,r,t in configured}
    for n,k in db.execute("SELECT node,condition FROM sd_cases WHERE ended IS NULL"):
        if k.startswith('["network",') or k.startswith('["telephony",'):
            if (n,k) not in enabled:
                issues.append("Retired monitor has an open incident. Review configuration.")
                break
    issues.extend(gap_messages)
    return {"ready":not issues,"totals":dict(totals),
            "gap_counts":dict(gaps),"gaps":issues}

def _configured_channel(db,owner):
    """Configured per-node alert channel (node_services), else TELEGRAM.
    Same source as app.api.ssl._alert_channel, read on the caller's
    connection. Network device ids have no node_services row, so they
    keep the TELEGRAM default the legacy network writer used."""
    try:
        row=db.execute(
            "SELECT channel FROM node_services WHERE node_id=? "
            "AND channel IS NOT NULL AND channel != '' LIMIT 1",
            (owner,)).fetchone()
        if row and row[0]:
            return str(row[0]).upper()
    except Exception:
        pass
    return "TELEGRAM"

def emit(db,family,owner,source,host,rev,started,levels,now=None):
    from app.core.db import maintenance_active
    # Scope mute resolved against the RAW owner id (node id, or raw
    # network device id -- never the network:<id> case owner).
    actions=publish(db,family,owner,source,host,rev,started,levels,
                    bool(maintenance_active(owner)),
                    _configured_channel(db,owner),now=now)
    if any(a in ("WARNING","CRITICAL","RESOLVED") for a in actions.values()):
        # Hand committed events to the one P0 dispatcher now; its
        # claim/lease + generation gate own delivery. Best effort:
        # the 15-min check worker retries anything left pending.
        # Only for the primary file DB: the dispatcher opens its own
        # connection to DB_PATH, so dispatching for a scratch/in-memory
        # connection could claim unrelated rows.
        try:
            import os
            from app.core.db import DB_PATH
            files=[r[2] for r in db.execute("PRAGMA database_list") if r[2]]
            if files and os.path.realpath(files[0])==os.path.realpath(DB_PATH):
                from app.core.check_producers import dispatch_check_events
                dispatch_check_events()
        except Exception:
            pass
    return actions
