#!/usr/bin/env python3
"""Read-only duplicate review queue. Never authorizes refactoring or deletion."""
from __future__ import annotations
import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import sys
from duplicate_audit import AuditError, require, MAX_INPUT_BYTES, valid_oid
from extended_audit import metadata, baseline_delta, group_members, load_manifest, unique_json

VERSION = '2.1.0'
MAX_WAIVERS = 2000
TICKET = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[1-9][0-9]{0,9}\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')

def fingerprint(key, members):
    payload = [list(key), [[*m, p] for m,p in sorted(members.items())]]
    return hashlib.sha256(json.dumps(payload,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()

def exact_date(value):
    require(isinstance(value,str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}',value) is not None,'INVALID_REVIEW_DATE')
    try: return date.fromisoformat(value)
    except ValueError as exc: raise AuditError('INVALID_REVIEW_DATE') from exc

def validate_waivers(rows, as_of):
    require(isinstance(rows,list) and len(rows)<=MAX_WAIVERS,'INVALID_WAIVER_LIST')
    result={}
    for w in rows:
        require(isinstance(w,dict) and set(w)=={'fingerprint','ticket','expires','reason'},'INVALID_WAIVER_FIELDS')
        fp=w['fingerprint'];ticket=w['ticket'];reason=w['reason'];expires=exact_date(w['expires'])
        require(isinstance(fp,str) and DIGEST.fullmatch(fp) is not None and fp not in result,'INVALID_OR_DUPLICATE_WAIVER')
        require(isinstance(ticket,str) and TICKET.fullmatch(ticket) is not None,'INVALID_WAIVER_TICKET')
        require(reason in ('compatibility','migration','distribution','independent_runtime'),'INVALID_WAIVER_REASON')
        require((expires-as_of).days<=90,'WAIVER_HORIZON_EXCEEDED')
        result[fp]={'ticket':ticket,'expires':expires.isoformat(),'reason':reason,'expired':expires<as_of}
    return result

def plan(base,current,waivers,as_of):
    """Use validated metadata audits; waiver is advisory and never suppresses a gate."""
    delta=baseline_delta(base,current)
    old=group_members(base);new=group_members(current)
    approved=validate_waivers(waivers,as_of)
    queue=[];used=set()
    for key,members in sorted(new.items()):
        previous=old.get(key,{})
        changed=[m for m,p in members.items() if not p and (m not in previous or previous[m])]
        active=[m for m,p in members.items() if not p]
        fp=fingerprint(key,members);w=approved.get(fp)
        if w: used.add(fp)
        if not active: status='PRESERVE_ALL_PROTECTED';priority=4
        elif changed: status='REVIEW_NEW_ACTIVE_MEMBER';priority=1
        elif len(active)>=2: status='REVIEW_EXISTING_ACTIVE_COPIES';priority=2
        else: status='PRESERVE_PROTECTED_COPY_REVIEW_OWNER';priority=3
        # An expiry or waiver is recorded independently. Neither overrides priority or gate.
        queue.append({'fingerprint':fp,'category':key[0],'git_blob_oid':key[1],
                      'priority':priority,'status':status,'new_active_members':len(changed),
                      'members':[{'repo':r,'path':p,'mode':mode,'protected':protected} for (r,p,mode),protected in sorted(members.items())],
                      'waiver':None if not w else {**w,'status':'EXPIRED' if w['expired'] else 'DECLARED_UNVERIFIED'},
                      'required_evidence':['owner_and_entrypoint_inventory','dependency_and_dynamic_hook_review','license_and_packaging_review','rollback_and_regression_proof'],
                      'automatic_mutation_allowed':False})
    queue.sort(key=lambda x:(x['priority'],x['category'],x['fingerprint']))
    return {'version':VERSION,'mode':'READ_ONLY','as_of':as_of.isoformat(),
            'baseline_delta':delta,'queue':queue,'unused_waivers':sorted(set(approved)-used),
            'expired_waivers':sum(w['expired'] for w in approved.values()),
            'gate':'REVIEW_REQUIRED' if delta['active_review_groups'] else 'NO_NEW_ACTIVE_EXACT_GROUP_MEMBERS',
            'deletions':0,'limitations':['Waiver ticket is a declaration, not verified owner authorization.','Expiry and exact member fingerprints are checked, but no waiver suppresses a baseline gate.','Only exact tracked copies are prioritized; no semantic equivalence, unused-code or safe-removal claim.']}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',required=True);p.add_argument('--base-manifest',required=True)
    p.add_argument('--waivers');p.add_argument('--as-of',required=True)
    p.add_argument('--protect-repo',action='append',default=['Checklist']);p.add_argument('--fail-on-new',action='store_true')
    a=p.parse_args(argv)
    try:
        now=exact_date(a.as_of);rows=[]
        if a.waivers:
            path=Path(a.waivers);require(path.stat().st_size<=MAX_INPUT_BYTES,'WAIVER_FILE_TOO_LARGE');rows=unique_json(path.read_bytes())
        result=plan(metadata(load_manifest(a.base_manifest),a.protect_repo),metadata(load_manifest(a.manifest),a.protect_repo),rows,now)
        print(json.dumps(result,indent=2,ensure_ascii=True))
        return 3 if a.fail_on_new and result['gate']=='REVIEW_REQUIRED' else 0
    except (AuditError,ValueError,OSError,UnicodeError,RecursionError) as exc:
        print(json.dumps({'status':'BLOCKED','error':str(exc) if isinstance(exc,AuditError) else 'INPUT_OR_IO_ERROR'}),file=sys.stderr);return 2

if __name__=='__main__': raise SystemExit(main())
