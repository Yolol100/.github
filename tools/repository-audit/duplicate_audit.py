#!/usr/bin/env python3
"""Read-only duplicate script inventory of pinned Git trees. No file mutation or network."""
from __future__ import annotations
import argparse
from collections import defaultdict
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

VERSION = '1.0.0'
SCRIPT_SUFFIXES = frozenset('.py .js .mjs .cjs .jsx .ts .tsx .php .ps1 .psm1 .sh .bash .cmd .bat .rb .go .lua .pl .java'.split())
PROTECTED_DIRS = frozenset('legacy rollback backups backup fixtures fixture test tests __tests__ vendor node_modules dist generated evidence snapshots'.split())
SENSITIVE = re.compile(r'(^|[._-])(secret|secrets|credentials?|tokens?|private[-_]?key|\.env)([._-]|$)', re.I)
PROTECTED_FILE = re.compile(r'(^|[._-])(rollback|backup|checkpoint|manifest|report|fixture|test|spec|evidence)([._-]|$)', re.I)
OID = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
NAME = re.compile(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?\Z')
MAX_ITEMS = 100000
MAX_INPUT_BYTES = 64 * 1024 * 1024

class AuditError(ValueError):
    pass

def require(condition, code):
    if not condition:
        raise AuditError(code)

def valid_oid(value):
    return isinstance(value, str) and OID.fullmatch(value) is not None

def valid_path(value):
    require(isinstance(value, str) and 0 < len(value) <= 4096, 'INVALID_PATH')
    require(not value.startswith('/') and '\\' not in value and all(ord(c) >= 32 and ord(c) != 127 for c in value), 'INVALID_PATH')
    require(all(p not in ('', '.', '..', '.git') for p in value.split('/')), 'INVALID_PATH')
    return value

@dataclass(frozen=True)
class Entry:
    repo: str
    path: str
    oid: str
    size: int
    mode: str
    protected: tuple[str, ...]


def protection(repo, path, protected_repos):
    parts = [p.casefold() for p in path.split('/')]
    reasons = []
    if repo.casefold() in protected_repos or repo.casefold().split('/')[-1] in protected_repos:
        reasons.append('protected_repository')
    if set(parts[:-1]) & PROTECTED_DIRS:
        reasons.append('protected_directory')
    if PROTECTED_FILE.search(parts[-1]):
        reasons.append('protected_filename')
    return tuple(reasons)


def parse_tree(repo, tree, protected_repos=()):
    """Validate complete GitHub Git Trees response; never fetch or emit file contents."""
    require(isinstance(repo, str) and NAME.fullmatch(repo) is not None, 'INVALID_REPOSITORY_LABEL')
    require(isinstance(tree, dict) and tree.get('truncated') is False, 'TREE_INCOMPLETE_OR_UNKNOWN')
    require(valid_oid(tree.get('sha')), 'INVALID_TREE_ID')
    rows = tree.get('tree')
    require(isinstance(rows, list) and len(rows) <= MAX_ITEMS, 'INVALID_TREE_ROWS')
    seen, entries, excluded = set(), [], defaultdict(int)
    protected = {r.casefold() for r in protected_repos}
    for row in rows:
        require(isinstance(row, dict), 'INVALID_TREE_ENTRY')
        path = valid_path(row.get('path'))
        require(path not in seen, 'DUPLICATE_TREE_PATH')
        seen.add(path)
        mode, kind, oid = row.get('mode'), row.get('type'), row.get('sha')
        require(valid_oid(oid) and len(oid) == len(tree['sha']), 'INVALID_BLOB_ID')
        require(isinstance(mode,str) and isinstance(kind,str) and (mode, kind) in {('040000','tree'),('100644','blob'),('100755','blob'),('120000','blob'),('160000','commit')}, 'INVALID_TREE_MODE_OR_TYPE')
        if kind == 'tree':
            continue
        if mode not in ('100644', '100755'):
            excluded['non_regular'] += 1
            continue
        name = PurePosixPath(path).name
        if any(SENSITIVE.search(part) or part.casefold() in ('.env', '.ssh') for part in path.split('/')):
            excluded['sensitive_name'] += 1
            continue
        if not (PurePosixPath(path).suffix.lower() in SCRIPT_SUFFIXES or (mode == '100755' and '.' not in name)):
            excluded['not_script'] += 1
            continue
        size = row.get('size')
        require(type(size) is int and size >= 0, 'INVALID_BLOB_SIZE')
        entries.append(Entry(repo, path, oid, size, mode, protection(repo, path, protected)))
    return entries, dict(sorted(excluded.items()))


def git_read(root, args):
    env = {k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS='1')
    try:
        p = subprocess.run(['git', '--no-optional-locks', '--no-replace-objects', '-C', str(root), *args], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuditError('GIT_READ_FAILED') from exc
    require(p.returncode == 0 and len(p.stdout) <= MAX_INPUT_BYTES, 'GIT_READ_FAILED')
    return p.stdout


def local_tree(root, ref='HEAD'):
    root = Path(root).resolve(strict=True)
    require(root.is_dir(), 'INVALID_REPO_ROOT')
    require(isinstance(ref,str) and not ref.startswith('-') and 0 < len(ref) <= 256, 'INVALID_REF')
    top = Path(git_read(root, ['rev-parse','--show-toplevel']).decode('utf-8').strip()).resolve(strict=True)
    require(top == root, 'REPO_ROOT_MISMATCH')
    commit = git_read(root,['rev-parse','--verify','--end-of-options',ref+'^{commit}']).decode('ascii').strip()
    require(valid_oid(commit), 'INVALID_COMMIT_ID')
    tree_id = git_read(root,['rev-parse','--verify',commit+'^{tree}']).decode('ascii').strip()
    require(valid_oid(tree_id), 'INVALID_TREE_ID')
    raw = git_read(root,['ls-tree','-r','-z','-l','--full-tree',commit])
    rows = []
    require(not raw or raw.endswith(b'\0'), 'INVALID_GIT_TREE_OUTPUT')
    for line in raw.split(b'\0')[:-1]:
        try:
            header, path = line.split(b'\t',1)
            mode, kind, oid, size = header.decode('ascii').split()
            row = {'mode':mode,'type':kind,'sha':oid,'path':path.decode('utf-8')}
            if size != '-': row['size'] = int(size)
        except (ValueError, UnicodeError) as exc:
            raise AuditError('INVALID_GIT_TREE_OUTPUT') from exc
        rows.append(row)
    return commit, {'sha':tree_id,'truncated':False,'tree':rows}


def report(sources, protected_repos=('Checklist',)):
    require(isinstance(sources,list) and 0 < len(sources) <= 100, 'INVALID_SOURCE_COUNT')
    names, items, evidence = set(), [], []
    for source in sources:
        require(isinstance(source,dict), 'INVALID_SOURCE')
        repo, commit, tree = source.get('repo'),source.get('commit'),source.get('tree')
        require(isinstance(repo,str) and repo.casefold() not in names, 'DUPLICATE_REPOSITORY_LABEL')
        require(valid_oid(commit), 'INVALID_COMMIT_ID')
        names.add(repo.casefold())
        files, excluded = parse_tree(repo,tree,protected_repos)
        require(len(commit)==len(tree['sha']), 'OBJECT_FORMAT_MISMATCH')
        items.extend(files)
        require(len(items) <= MAX_ITEMS, 'TOTAL_SCRIPT_LIMIT')
        evidence.append({'repo':repo,'commit':commit,'tree':tree['sha'],'scripts':len(files),'excluded':excluded})
    by_oid, by_name = defaultdict(list), defaultdict(list)
    for e in items:
        by_oid[e.oid].append(e)
        by_name[PurePosixPath(e.path).name.casefold()].append(e)
    def describe(e):
        return {'repo':e.repo,'path':e.path,'mode':e.mode,'protection':list(e.protected)}
    groups = []
    for oid, es in sorted(by_oid.items()):
        require(len({e.size for e in es}) == 1, 'INCONSISTENT_BLOB_SIZE')
        if len(es)<2: continue
        es.sort(key=lambda e:(e.repo.casefold(),e.path))
        groups.append({'git_blob_oid':oid,'bytes':es[0].size,'scope':'cross_repository' if len({e.repo for e in es})>1 else 'within_repository','mode_mismatch':len({e.mode for e in es})>1,'status':'PRESERVE_PROTECTED' if any(e.protected for e in es) else 'REVIEW_ONLY','members':[describe(e) for e in es]})
    collisions = []
    for name, es in sorted(by_name.items()):
        if len({e.oid for e in es})>1:
            collisions.append({'basename':name,'status':'NAME_COLLISION_NOT_DUPLICATE_PROOF','members':[describe(e)|{'git_blob_oid':e.oid} for e in sorted(es,key=lambda e:(e.repo.casefold(),e.path))]})
    return {'version':VERSION,'mode':'READ_ONLY','sources':evidence,'scripts':len(items),'exact_groups':len(groups),'review_groups':sum(g['status']=='REVIEW_ONLY' for g in groups),'protected_groups':sum(g['status']=='PRESERVE_PROTECTED' for g in groups),'groups':groups,'name_collisions':collisions,'deletions':0,'limitations':['Git blob equality is exact stored-content identity within the same object format, not proof of safe removal. LFS pointer equality is not underlying object verification.','Only tracked entries at supplied commits; uncommitted and untracked files not scanned.','No semantic equivalence, dependency or runtime claims; different-content basename matches are advisory.','No automatic canonical-file selection, moves, deletion, commit or publication.','External tree metadata must be acquired from an authenticated trusted Git source; local mode obtains metadata from Git directly.']}


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', nargs=3, action='append', metavar=('LABEL','ROOT','REF'), default=[])
    ap.add_argument('--manifest',type=Path,help='JSON list of {repo,commit,tree} with complete pinned Git tree responses')
    ap.add_argument('--protect-repo',action='append',default=['Checklist'])
    ap.add_argument('--fail-on-review',action='store_true',help='Exit 3 if unprotected exact duplicate groups exist')
    args=ap.parse_args(argv)
    try:
        sources=[]
        if args.manifest:
            require(args.manifest.stat().st_size<=MAX_INPUT_BYTES,'MANIFEST_TOO_LARGE')
            sources=json.loads(args.manifest.read_text(encoding='utf-8'))
            require(isinstance(sources,list),'INVALID_MANIFEST')
        for name,root,ref in args.repo:
            commit,tree=local_tree(root,ref)
            sources.append({'repo':name,'commit':commit,'tree':tree})
        result=report(sources,args.protect_repo)
        print(json.dumps(result,indent=2,ensure_ascii=True))
        return 3 if args.fail_on_review and result['review_groups'] else 0
    except (AuditError,ValueError,OSError) as exc:
        print(json.dumps({'status':'BLOCKED','error':str(exc) if isinstance(exc,AuditError) else 'INPUT_OR_IO_ERROR'}),file=sys.stderr)
        return 2

if __name__=='__main__':
    raise SystemExit(main())
