"""Deterministic, read-only SPL drafts. No Splunk connection or execution."""
from dataclasses import dataclass, asdict
import re

TEMPLATES = {
    "Failed logins followed by success": ("4624", "4625"),
    "Failed login burst": ("4625",),
    "New Windows account": ("4720",),
    "Security-enabled group member added": ("4728", "4732", "4756"),
    "Other / custom": (),
}
ALIASES = {
    "user": ("user", "TargetUserName", "Target_User_Name", "Account_Name"),
    "src": ("src_ip", "src", "IpAddress", "Source_Network_Address"),
    "signature_id": ("EventCode", "EventID", "signature_id"),
    "dest": ("host", "dest", "ComputerName"),
}
AUTH = set(list(TEMPLATES)[:2])

def fields_from_text(s):
    return list(dict.fromkeys(x for x in re.split(r"[,\s;]+", s.strip()) if x))

def valid_field(s):
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.:-]*", s or ""))

def spl_literal(s):
    if not s or any(ord(c)<32 for c in s):
        raise ValueError("Index and sourcetype must be nonempty single-line values.")
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

def base_search(index, sourcetype):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", index or ""):
        raise ValueError("Enter one exact index name (letters, numbers, underscore or dash).")
    return "index=" + spl_literal(index) + (" sourcetype=" + spl_literal(sourcetype) if sourcetype else "")

def suggest_mapping(fields):
    return {k: next((x for x in opts if x in fields and valid_field(x)), "") for k, opts in ALIASES.items()}

@dataclass
class Case:
    description: str
    source: str
    index: str
    sourcetype: str
    fields: list
    template: str
    mapping: dict
    threshold: int = 5
    window: int = 10
    es_version: str = "ES 8.x"
    customer: str = ""

def generate(c):
    if c.template not in TEMPLATES or not c.description.strip():
        raise ValueError("Select a template and enter the use case description.")
    if not 1 <= c.threshold <= 100 or not 1 <= c.window <= 60:
        raise ValueError("Threshold/window out of range.")
    base = base_search(c.index, c.sourcetype)
    codes = TEMPLATES[c.template]
    auth = c.template in AUTH
    sequence = c.template == "Failed logins followed by success"
    required = (["_time", "user", "src", "signature_id"] if auth else ["_time", "signature_id"] if codes else [])
    missing = [k for k in required if (k == "_time" and k not in c.fields) or (k != "_time" and (c.mapping.get(k) not in c.fields or not valid_field(c.mapping.get(k))))]
    mapped = {k: v for k, v in c.mapping.items() if k in ALIASES and v in c.fields and valid_field(v)}
    event = mapped.get("signature_id")
    filtered = base + (" (" + " OR ".join(f'{event}="{x}"' for x in codes) + ")" if event and codes else "")
    mapping = [{"CIM / role":k, "Input field":mapped.get(k) or "Not supplied",
                "Validation": {"user":"Verify target account and domain", "src":"Verify true source address", "signature_id":"Verify Windows event ID", "dest":"Verify event-generating endpoint"}[k]} for k in ALIASES]
    if auth: mapping.append({"CIM / role":"action", "Input field":"Derived from event ID", "Validation":"4624=success, 4625=failure"})
    warnings = ["Draft only: validate field semantics, time ordering, source coverage and SPL in Splunk before enabling.",
                "Windows 4624/4625 are recorded on the system handling the logon; DC-only collection can miss endpoint logons. Consider 4771/4776 separately.",
                "For account/group changes, actor, target and group fields must be independently verified; do not assume user identifies actor."]
    query = ""
    if missing: warnings.append("Missing required inputs: " + ", ".join(missing))
    elif codes:
        query = filtered + f'\n| eval uc_event=tostring(\'{event}\')'
        if auth:
            query += f"\n| eval uc_user=lower(trim('{mapped['user']}')), uc_src=lower(trim('{mapped['src']}'))"
            query += '\n| where isnotnull(uc_user) AND uc_user!="" AND uc_user!="-" AND isnotnull(uc_src) AND uc_src!="" AND uc_src!="-"'
            query += '\n| eval action=if(uc_event="4625","failure","success"), uc_failed=if(uc_event="4625",1,0), uc_fail_time=if(uc_event="4625",_time,null())'
            query += '\n| sort 0 _time'
            if sequence:
                query += '\n| streamstats current=f count(eval(action="success")) as uc_episode by uc_user uc_src\n| fillnull value=0 uc_episode'
                query += f'\n| streamstats current=f time_window={c.window}m sum(uc_failed) as failed_attempts min(uc_fail_time) as first_failure max(uc_fail_time) as last_failure by uc_user uc_src uc_episode'
                query += f'\n| where action="success" AND failed_attempts>={c.threshold} AND last_failure<_time'
            else:
                query += f'\n| streamstats time_window={c.window}m count as failed_attempts min(_time) as first_failure by uc_user uc_src\n| where failed_attempts={c.threshold}'
            query += '\n| eval user=uc_user, src=uc_src'
            if mapped.get("dest"): query += f"\n| eval dest='{mapped['dest']}'"
            warnings.append("Same-second order is ambiguous; sequence ignores failures tied with success. Streamstats limits and shared/NAT IPs may affect results.")
        else:
            for k in ("user","dest"):
                if k in mapped: query += f"\n| eval {k}='{mapped[k]}'"
            warnings.append("Event-based draft detects all matching changes, not specifically malicious or privileged changes. Review actor/target/group and scope before production.")
    else:
        warnings.append("No deterministic template for this request. Use AI draft or define explicit event and correlation logic manually.")
    schedule = query + '\n| addinfo\n| where _time>=info_max_time-300\n| fields - info_*' if query else ""
    if auth and query: schedule += '\n| table _time user src dest action failed_attempts first_failure last_failure'
    deploy = [
      "Search & Reporting: run the discovery queries and then the detection on a bounded historical event-time range.",
      "Verify data onboarding, sourcetype and field semantics. For persistent CIM normalization use an approved TA/app and search-time field aliases/evals; confirm Authentication data model constraints and tags. The search-local eval is not a permanent CIM change.",
      ("ES 8.x: open Security content / Configure > Content management, create an event-based detection (menu wording depends on release)." if c.es_version=="ES 8.x" else "ES 7.x or earlier: Configure > Content Management > Create New Content > Correlation Search."),
      f"Suggested cron */5 * * * *; earliest -{c.window+10 if auth else 10}m@m; latest -5m@m; use scheduled SPL, which emits only the final 5 minute slice. Adjust to measured ingestion delay.",
      "Run as an approved service owner, trigger on results > 0, map user/src/dest only if verified, configure finding/notable or approved risk action. Review deduplication and backfill separately.",
      "Validate in a test environment; peer review, tune false positives and monitor scheduler errors before enabling."
    ]
    tests = ([f"{c.threshold} failures then success, same user/src inside {c.window}m -> alert",
              f"{c.threshold-1} failures then success -> no alert", "Success before failures -> no alert",
              "Different user or source -> no alert", "Success outside window -> no alert",
              "Intervening success then enough fresh failures -> second alert only when threshold met again",
              "Equal-second timestamps -> review ambiguous sequence"] if sequence else
             [f"{c.threshold} failures in {c.window}m -> alert", "Below threshold or different source -> no alert"] if auth else
             ["Matching event -> candidate", "Unrelated event -> no candidate", "Authorized change -> document tuning"] if codes else
             ["Define expected positive, negative and boundary events before implementation."])
    tests += ["Missing critical field -> no assumption; fix mapping", "Scheduled overlap / delayed ingestion -> verify duplicates and misses", "Check event count and run time at representative volume"]
    mitre = (["T1110.001 Password Guessing (possible)", "T1078 Valid Accounts (context only; success is not proof of compromise)"] if sequence else
             ["T1110.001 Password Guessing (possible)"] if auth else
             ["T1136.002 Domain Account or T1136.001 Local Account depending on scope"] if codes==("4720",) else
             ["T1098 Account Manipulation (possible; verify group and intent)"] if codes else ["Not mapped; identify behavior first."])
    return dict(case=asdict(c), missing=missing, mapping=mapping, query=query, scheduled_query=schedule,
        logic=f"{c.template}: {c.threshold} events / {c.window} min" if auth else c.template,
        deploy=deploy, tests=tests, mitre=mitre, warnings=warnings, base=base, filtered=filtered)

def troubleshooting(plan, step):
    c=plan["case"]; base=plan["base"]; filt=plan["filtered"]
    m={k:v for k,v in c["mapping"].items() if v in c["fields"] and valid_field(v)}
    if step==0:
        return ("Verify ingestion", base+"\n| stats count latest(_time) as last_seen by host sourcetype\n| convert ctime(last_seen)", "No results: check selected index/time range and permissions, forwarder and input health; re-run.")
    if step==1:
        field=m.get("signature_id")
        return ("Verify event types", base+(f"\n| stats count by {field}" if field else "\n| fieldsummary"), "Missing events: inspect Windows audit policy and collection scope; confirm event ID field. Update mapping before proceeding.")
    if step==2:
        fs=[v for k,v in m.items() if k in ("user","src","signature_id")]
        return ("Verify field coverage", filt+"\n| stats count as total"+''.join(f" count('{v}') as populated_{i}" for i,v in enumerate(fs)) if fs else filt+"\n| fieldsummary", "Inspect sample raw events locally. Check null, dash and multivalue fields, account format and IP semantics.")
    if step==3:
        return ("Validate chronology / detection", plan["query"] or filt+"\n| head 50", "No matches: check group keys, ordering, threshold, time window, ingestion lag and event semantics. A zero result can be correct.")
    if step==4:
        return ("Measure ingestion lag", filt+"\n| eval delay_seconds=_indextime-_time\n| stats perc95(delay_seconds) as p95 max(delay_seconds) as max_delay by host", "Adjust lookback/delay if needed; investigate negative delay or clock mismatch and test backfill.")
    return ("Check scheduling and alert action", 'index=_internal sourcetype=scheduler\n| stats count values(status) as status latest(_time) as last_run by savedsearch_name\n| convert ctime(last_run)', "Locate your saved search; verify permissions, dispatch, action configuration and suppression. Check ES findings/notables separately.")

def simulate_sequence(events, threshold=5, window=600):
    """Independent reference for expected logic on synthetic (time,user,src,event_id) rows."""
    history={}; hits=[]
    for t,u,s,code in sorted(events,key=lambda x:x[0]):
        if not u or not s or u=="-" or s=="-": continue
        key=(u.lower().strip(),s.lower().strip())
        prior=[v for v in history.get(key,[]) if v>=t-window]
        if str(code)=="4625": history[key]=prior+[t]
        elif str(code)=="4624":
            if len(prior)>=threshold and max(prior)<t: hits.append((t,*key))
            history[key]=[]
    return hits
