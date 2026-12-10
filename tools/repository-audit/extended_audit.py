#!/usr/bin/env python3
"""Bounded, read-only extension: metadata, baseline and optional pinned Python analysis."""
from __future__ import annotations
import argparse
import ast
from collections import defaultdict, Counter
from dataclasses import dataclass
import hashlib
import io
import itertools
import json
from pathlib import Path, PurePosixPath
import sys
import tokenize
import keyword
import re

from duplicate_audit import (AuditError, require, report, protection,
                             SENSITIVE, local_tree, git_read, MAX_INPUT_BYTES, valid_path)

VERSION = '2.0.0'
POLICY = 'repository-audit-v2.0.0'
CONFIG_NAMES = {'package.json','composer.json','pyproject.toml','requirements.txt',
                'package-lock.json','composer.lock','uv.lock','pnpm-lock.yaml','yarn.lock'}
MAX_FILE = 256 * 1024
MAX_TOTAL = 12 * 1024 * 1024
MAX_FUNCTIONS = 600
MAX_FUNCTION_TOKENS = 2000
MAX_TOTAL_FUNCTION_TOKENS = 300000
MAX_PAIRS = 200000
MAX_FINDINGS = 2000
MIN_TOKENS = 40
NEAR_THRESHOLD = .85


def category(path):
    p = PurePosixPath(path)
    if len(p.parts) >= 3 and p.parts[:2] == ('.github','workflows') and p.suffix.lower() in {'.yml','.yaml'}:
        return 'workflow'
    if p.name.lower() in CONFIG_NAMES:
        return 'dependency_config'
    return None


def sensitive(path):
    return any(SENSITIVE.search(x) or x.casefold() in {'.env','.ssh'} for x in path.split('/'))


def metadata(sources, protected_repos):
    # The v1 engine validates all tree paths, ids, modes, source identity and completeness.
    exact = report(sources, protected_repos)
    protect = {x.casefold() for x in protected_repos}
    groups = defaultdict(list)
    counts = Counter()
    sizes = {}
    for src in sources:
        for row in src['tree']['tree']:
            path = row['path']; cat = category(path)
            if not cat or row['mode'] not in {'100644','100755'} or sensitive(path):
                continue
            size = row.get('size')
            require(type(size) is int and size >= 0, 'INVALID_CONFIG_SIZE')
            key = (cat,row['sha'])
            require(key not in sizes or sizes[key] == size, 'INCONSISTENT_CONFIG_SIZE')
            sizes[key] = size
            counts[cat] += 1
            groups[key].append({'repo':src['repo'],'path':path,'mode':row['mode'],
                                'protection':list(protection(src['repo'],path,protect))})
    matches = []
    for (cat,oid),members in sorted(groups.items()):
        if len(members)<2: continue
        matches.append({'category':cat,'git_blob_oid':oid,'bytes':sizes[(cat,oid)],
                        'status':'PRESERVE_PROTECTED' if any(m['protection'] for m in members) else 'REVIEW_ONLY',
                        'members':sorted(members,key=lambda m:(m['repo'].casefold(),m['path']))})
    return {'version':VERSION,'policy':POLICY,'mode':'READ_ONLY','protected_repos':sorted(protect),
            'exact_scripts':exact,'metadata_counts':dict(sorted(counts.items())),
            'metadata_groups':matches,'deletions':0}


def group_members(audit):
    out = {}
    for g in audit['exact_scripts']['groups'] + audit['metadata_groups']:
        key = (g.get('category','script'),g['git_blob_oid'])
        out[key] = {(m['repo'],m['path'],m['mode']):bool(m['protection']) for m in g['members']}
    return out


def baseline_delta(base, current):
    require(base['policy']==current['policy'] and base['protected_repos']==current['protected_repos'], 'BASELINE_POLICY_MISMATCH')
    def scope(a):
        return {(s['repo'],len(s['commit'])) for s in a['exact_scripts']['sources']}
    require(scope(base)==scope(current), 'BASELINE_SCOPE_MISMATCH')
    before, after = group_members(base), group_members(current)
    additions=[]; removed=0
    for key, members in sorted(after.items()):
        old = before.get(key,{})
        new = [(*m,p) for m,p in sorted(members.items()) if m not in old or (old[m] and not p)]
        if new:
            additions.append({'category':key[0],'git_blob_oid':key[1],
                              'members':[{'repo':r,'path':p,'mode':mode,'protected':protected} for r,p,mode,protected in new],
                              'status':'REVIEW_NEW_ACTIVE_MEMBER' if any(not m[-1] for m in new) else 'PRESERVE_NEW_PROTECTED_MEMBER'})
    for key, members in before.items():
        removed += len(members.keys()-after.get(key,{}).keys())
    return {'new_groups_or_members':additions,'active_review_groups':sum(x['status']=='REVIEW_NEW_ACTIVE_MEMBER' for x in additions),
            'removed_group_members':removed,'note':'Membership changes are review signals; a rename or a changed mode can be reported as new.'}


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def tokens(text):
    result=[]
    for t in tokenize.generate_tokens(io.StringIO(text).readline):
        if t.type in {tokenize.COMMENT,tokenize.NL,tokenize.NEWLINE,tokenize.ENDMARKER}: continue
        if t.type in {tokenize.INDENT,tokenize.DEDENT}:
            result.append(tokenize.tok_name[t.type]);continue
        result.append(t.string)
    return result


def relaxed(seq):
    out=[]
    for t in seq:
        if t in {'INDENT','DEDENT'} or keyword.iskeyword(t): out.append(t)
        elif t.isidentifier(): out.append('<ID>')
        elif t and (t[0].isdigit() or t[0] in "'\""): out.append('<LITERAL>')
        else: out.append(t)
    return out


def shingles(seq):
    return frozenset(digest(json.dumps(seq[i:i+5],ensure_ascii=True)) for i in range(len(seq)-4))


@dataclass(frozen=True)
class Function:
    repo: str
    path: str
    start: int
    end: int
    strict: str
    structure: str
    grams: frozenset
    count: int
    protected: bool


def extract(repo,path,raw,protected=False,limit=MAX_FUNCTIONS,token_budget=MAX_TOTAL_FUNCTION_TOKENS):
    # tokenize.detect_encoding handles Python encoding declarations without executing code.
    encoding,_ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    text=raw.decode(encoding)
    tree=ast.parse(text,filename='<pinned blob>')
    found=[]; limited=False; used=0
    for node in ast.walk(tree):
        if not isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)): continue
        # ast.unparse is only used on parsed, bounded AST; source is never executed.
        seq=tokens(ast.unparse(node))
        if len(seq)<MIN_TOKENS: continue
        if len(seq)>MAX_FUNCTION_TOKENS or len(found)>=limit or used+len(seq)>token_budget:
            limited=True; continue
        used+=len(seq)
        norm=relaxed(seq)
        found.append(Function(repo,path,node.lineno,node.end_lineno,digest(ast.dump(node,include_attributes=False)),
                              digest(json.dumps(norm,ensure_ascii=True)),shingles(norm),len(seq),protected))
    return found, limited


def pinned_blob(root, row):
    raw=git_read(root,['cat-file','blob',row['sha']])
    require(len(raw)==row['size'] and len(raw)<=MAX_FILE,'BLOB_SIZE_MISMATCH')
    alg='sha1' if len(row['sha'])==40 else 'sha256'
    require(hashlib.new(alg,b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['sha'],'BLOB_HASH_MISMATCH')
    return raw


def functions_compare(functions, pair_limit=MAX_PAIRS, finding_limit=MAX_FINDINGS):
    findings=[]; pairs=0; limited=False
    ordered=sorted(functions,key=lambda x:(x.repo.casefold(),x.path,x.start,x.end))
    for a,b in itertools.combinations(ordered,2):
        if pairs>=pair_limit or len(findings)>=finding_limit:
            limited=True;break
        pairs+=1
        if a.repo==b.repo and a.path==b.path and a.start<=b.end and b.start<=a.end: continue
        if a.strict==b.strict: kind,score='PYTHON_AST_EXACT',1.0
        elif a.structure==b.structure: kind,score='PYTHON_RELAXED_TOKENS',1.0
        else:
            if min(a.count,b.count)/max(a.count,b.count)<.7: continue
            union=len(a.grams|b.grams)
            score=len(a.grams&b.grams)/union if union else 0.0
            if score<NEAR_THRESHOLD: continue
            kind='PYTHON_NEAR_MISS_HEURISTIC'
        def loc(x): return {'repo':x.repo,'path':x.path,'start_line':x.start,'end_line':x.end,'protected':x.protected}
        findings.append({'kind':kind,'similarity':round(score,4),'status':'PRESERVE_PROTECTED' if a.protected or b.protected else 'REVIEW_ONLY','members':[loc(a),loc(b)]})
    return {'pairs_checked':pairs,'limited':limited,'findings':findings}


def unique_json(raw):
    def pairs(xs):
        result={}
        for k,v in xs:
            require(k not in result,'DUPLICATE_JSON_KEY');result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=pairs)


def package_versions(repo,path,raw):
    data=unique_json(raw)
    require(isinstance(data,dict),'INVALID_PACKAGE_MANIFEST')
    ecosystem='npm' if PurePosixPath(path).name=='package.json' else 'composer'
    sections=('dependencies','devDependencies','peerDependencies','optionalDependencies') if ecosystem=='npm' else ('require','require-dev')
    rows=[]
    for s in sections:
        entries=data.get(s,{})
        require(isinstance(entries,dict),'INVALID_DEPENDENCY_SECTION')
        for name,version in entries.items():
            # Never include arbitrary URLs, local paths, private credentials or version expressions in reports.
            if not isinstance(name,str) or not isinstance(version,str) or len(name)>214 or len(version)>512: continue
            if not re.fullmatch(r'[@A-Za-z0-9._/-]+',name) or sensitive(name): continue
            rows.append((ecosystem,digest(name),digest(version),repo,path,s))
    return rows


def version_drift(rows):
    groups=defaultdict(list)
    for eco,name,version,repo,path,section in rows:
        groups[(eco,name)].append((version,repo,path,section))
    out=[]
    for (eco,name),values in sorted(groups.items()):
        if len({v[0] for v in values})<2: continue
        out.append({'ecosystem':eco,'dependency_fingerprint':name,'status':'DECLARED_SPEC_DIFFERENCE_REVIEW_ONLY',
                    'members':[{'spec_fingerprint':v,'repo':r,'path':p,'section':s} for v,r,p,s in sorted(values)]})
    return out


def deep_scan(sources, roots, protected_repos):
    """Only explicitly supplied local Git roots; no checkout, downloads or target execution."""
    protect={x.casefold() for x in protected_repos}
    functions=[]; deps=[]; skipped=Counter(); errors=Counter(); total=0; files=0; function_tokens=0
    for src in sorted(sources,key=lambda x:x['repo'].casefold()):
        root=roots.get(src['repo'])
        if root is None:
            skipped['NO_LOCAL_PINNED_ROOT']+=1; continue
        for row in sorted(src['tree']['tree'],key=lambda x:x['path']):
            path=row['path']; p=PurePosixPath(path)
            is_py=p.suffix.lower()=='.py'; is_package=p.name in {'package.json','composer.json'}
            if not (is_py or is_package) or row['mode'] not in {'100644','100755'} or sensitive(path): continue
            if type(row.get('size')) is not int or row['size']<0:
                errors['INVALID_DEEP_SIZE']+=1;continue
            if row['size']>MAX_FILE or total+row['size']>MAX_TOTAL:
                skipped['BYTE_LIMIT']+=1;continue
            if is_py and (len(functions)>=MAX_FUNCTIONS or function_tokens>=MAX_TOTAL_FUNCTION_TOKENS):
                skipped['FUNCTION_LIMIT']+=1;continue
            total+=row['size']
            try:
                raw=pinned_blob(root,row);files+=1
                if is_py:
                    fs,limited=extract(src['repo'],path,raw,bool(protection(src['repo'],path,protect)),MAX_FUNCTIONS-len(functions),MAX_TOTAL_FUNCTION_TOKENS-function_tokens)
                    if limited: skipped['FUNCTION_LIMIT']+=1
                    function_tokens+=sum(f.count for f in fs); functions.extend(fs)
                else: deps.extend(package_versions(src['repo'],path,raw))
            except (AuditError,ValueError,UnicodeError,LookupError,SyntaxError,tokenize.TokenError,RecursionError):
                errors['PARSE_OR_PINNED_READ_FAILED']+=1
    comparisons=functions_compare(functions)
    return {'status':'PARTIAL' if skipped or errors or comparisons['limited'] else 'COMPLETE_WITHIN_DECLARED_SCOPE',
            'scope':'Python function heuristics and npm/composer declared version strings only',
            'files_read':files,'bytes_budgeted':total,'functions':len(functions),'skipped':dict(skipped),'errors':dict(errors),
            'function_clones':comparisons,'dependency_spec_drift':version_drift(deps),
            'limitations':['No semantic equivalence, actual package resolution, vulnerability or unused-code proof.','AST and relaxed token matches are advisory; identifiers and literals can change behaviour.','Only bounded local Git blobs; no source snippets or raw dependency specifications in output.']}


def load_manifest(path):
    p=Path(path);require(p.stat().st_size<=MAX_INPUT_BYTES,'MANIFEST_TOO_LARGE')
    data=unique_json(p.read_bytes());require(isinstance(data,list),'INVALID_MANIFEST');return data


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',nargs=3,action='append',default=[],metavar=('LABEL','ROOT','REF'))
    p.add_argument('--manifest');p.add_argument('--base-manifest');p.add_argument('--base',nargs=3,action='append',default=[],metavar=('LABEL','ROOT','REF'))
    p.add_argument('--protect-repo',action='append',default=['Checklist']);p.add_argument('--deep',action='store_true');p.add_argument('--fail-on-new',action='store_true')
    a=p.parse_args(argv)
    def load(manifest,repos):
        src=load_manifest(manifest) if manifest else [];roots={}
        for label,root,ref in repos:
            commit,tree=local_tree(root,ref);src.append({'repo':label,'commit':commit,'tree':tree});roots[label]=Path(root).resolve()
        return src,roots
    try:
        src,roots=load(a.manifest,a.repo);current=metadata(src,a.protect_repo)
        require(not a.fail_on_new or a.base or a.base_manifest,'BASELINE_REQUIRED')
        if a.base or a.base_manifest:
            base,_=load(a.base_manifest,a.base);current['baseline_delta']=baseline_delta(metadata(base,a.protect_repo),current)
        if a.deep: current['deep']=deep_scan(src,roots,a.protect_repo)
        print(json.dumps(current,indent=2,ensure_ascii=True))
        if a.deep and current['deep']['status']=='PARTIAL': return 2
        return 3 if a.fail_on_new and current['baseline_delta']['active_review_groups'] else 0
    except (AuditError,ValueError,OSError,UnicodeError,RecursionError) as exc:
        print(json.dumps({'status':'BLOCKED','error':str(exc) if isinstance(exc,AuditError) else 'INPUT_OR_IO_ERROR'}),file=sys.stderr);return 2


if __name__=='__main__': raise SystemExit(main())
