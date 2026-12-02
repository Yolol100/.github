#!/usr/bin/env python3
"""Advisory lexical duplicate-block scanner for explicit pinned Git snapshots."""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
from importlib.metadata import distribution, PackageNotFoundError
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import time
from duplicate_audit import AuditError, local_tree, protection, require
from extended_audit import metadata, pinned_blob, sensitive, MAX_FILE

LANGUAGES = {'.php':'php', '.js':'js', '.mjs':'js', '.cjs':'js', '.ts':'ts',
             '.jsx':'jsx', '.tsx':'tsx', '.lua':'lua', '.sh':'bash', '.bash':'bash',
             '.ps1':'powershell', '.psm1':'powershell', '.py':'python'}
MAX_FILES = 80
MAX_SCAN_SECONDS = 120
MAX_BYTES = 8 * 1024 * 1024
MAX_TOKENS = 100000
MAX_PAIRS = 100000
MAX_EXTENSIONS = 300000
MAX_FINDINGS = 500
MAX_OCCURRENCES = 64
WINDOW = 40
MIN_LINES = 5
HEX = re.compile(r'[0-9a-f]{64}\Z')

@dataclass(frozen=True)
class Document:
    repo: str
    path: str
    language: str
    protected: bool
    tokens: tuple


def lex(language, raw, timeout=5):
    require(language in LANGUAGES.values() and len(raw) <= MAX_FILE, 'LEXER_INPUT_INVALID')
    try:
        package = distribution('Pygments')
        require(package.version == '2.20.0', 'LEXER_VERSION_MISMATCH')
        library = Path(package.locate_file('')).resolve(strict=True)
        p = subprocess.run([sys.executable,'-I','-S','-B',str(Path(__file__).with_name('lexer_worker.py').resolve()),language,str(library)], input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={'LANG':'C.UTF-8'}, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired, PackageNotFoundError) as exc:
        raise AuditError('LEXER_PROCESS_BLOCKED') from exc
    require(len(p.stdout) <= 4 * 1024 * 1024,'LEXER_PROCESS_BLOCKED')
    if p.returncode != 0:
        known = {'LEXER_VERSION_MISMATCH', 'LEXER_INPUT_INVALID', 'LEXER_UNRECOGNIZED_INPUT',
                 'LEXER_TOKEN_LIMIT', 'LEXER_INCOMPLETE_INPUT', 'LEXER_ARGUMENTS',
                 'LEXER_PACKAGE_MISSING', 'LEXER_ENCODING_ERROR'}
        try:
            code = json.loads(p.stdout).get('status') if p.returncode == 2 and len(p.stdout) <= 256 else None
        except (ValueError, AttributeError, TypeError):
            code = None
        raise AuditError(code if isinstance(code, str) and code in known else 'LEXER_PROCESS_BLOCKED')
    try:
        rows=json.loads(p.stdout)['tokens']
        require(isinstance(rows,list) and len(rows)<=20000,'LEXER_OUTPUT_INVALID')
        previous=0
        for row in rows:
            require(isinstance(row,list) and len(row)==4 and all(isinstance(s,str) and HEX.fullmatch(s) for s in row[:2]),'LEXER_OUTPUT_INVALID')
            require(all(type(n) is int for n in row[2:]) and 0<row[2]<=row[3] and previous<=row[2],'LEXER_OUTPUT_INVALID')
            previous=row[2]
        return tuple(tuple(r) for r in rows)
    except (ValueError,TypeError,KeyError,RecursionError) as exc:
        raise AuditError('LEXER_OUTPUT_INVALID') from exc


def compare(docs, normalized=False, pair_limit=MAX_PAIRS, extension_limit=MAX_EXTENSIONS, finding_limit=MAX_FINDINGS):
    """Maximal matching windows; per-language only; deterministic bounded candidate work."""
    docs=sorted(docs,key=lambda d:(d.language,d.repo.casefold(),d.path))
    index=defaultdict(list);findings=[];pairs=extensions=0;limited=False
    def loc(d,i,n):
        return {'repo':d.repo,'path':d.path,'start_line':d.tokens[i][2],'end_line':d.tokens[i+n-1][3],'protected':d.protected}
    column=int(normalized)
    seq=[tuple(bytes.fromhex(t[column]) for t in d.tokens) for d in docs]
    for di,d in enumerate(docs):
        s=seq[di]
        for i in range(len(s)-WINDOW+1):
            if pairs>=pair_limit or extensions>=extension_limit or len(findings)>=finding_limit:
                return {'findings':findings,'pairs_checked':pairs,'extensions':extensions,'limited':True}
            key=(d.language,hashlib.sha256(b''.join(s[i:i+WINDOW])).digest())
            for dj,j in index[key]:
                if pairs>=pair_limit or extensions>=extension_limit or len(findings)>=finding_limit:
                    return {'findings':findings,'pairs_checked':pairs,'extensions':extensions,'limited':True}
                pairs+=1;other=docs[dj];q=seq[dj]
                if di==dj and i-j<WINDOW: continue
                if i and j and s[i-1]==q[j-1]: continue
                if s[i:i+WINDOW]!=q[j:j+WINDOW]: continue
                n=WINDOW
                bound=min(len(s)-i,len(q)-j,i-j if di==dj else MAX_TOKENS)
                while n<bound and s[i+n]==q[j+n]:
                    if extensions>=extension_limit:
                        return {'findings':findings,'pairs_checked':pairs,'extensions':extensions,'limited':True}
                    extensions+=1;n+=1
                a,b=loc(other,j,n),loc(d,i,n)
                if min(a['end_line']-a['start_line']+1,b['end_line']-b['start_line']+1)<MIN_LINES:continue
                if normalized and all(other.tokens[j+k][0]==d.tokens[i+k][0] for k in range(n)):continue
                findings.append({'kind':'LEXICAL_NORMALIZED_HEURISTIC' if normalized else 'LEXICAL_EXACT_TOKENS','language':d.language,'tokens':n,'members':[a,b],'status':'PRESERVE_PROTECTED' if d.protected or other.protected else 'REVIEW_ONLY'})
            if len(index[key])<MAX_OCCURRENCES:index[key].append((di,i))
            else:limited=True
    return {'findings':findings,'pairs_checked':pairs,'extensions':extensions,'limited':limited}


def scan(sources, roots, protected_repos, normalized=False):
    deadline=time.monotonic()+MAX_SCAN_SECONDS
    metadata(sources,protected_repos)  # Validate all identities, paths, sizes and complete trees first.
    protect={r.casefold() for r in protected_repos};docs=[];skips=Counter();errors=Counter();counts=Counter();total=token_count=attempts=0
    for src in sorted(sources,key=lambda x:x['repo'].casefold()):
        root=roots.get(src['repo'])
        if root is None:
            errors['PINNED_ROOT_MISSING']+=1;continue
        for row in sorted(src['tree']['tree'],key=lambda x:x['path']):
            path=row['path'];language=LANGUAGES.get(PurePosixPath(path).suffix.lower())
            if not language or row['mode'] not in {'100644','100755'} or sensitive(path):continue
            size=row.get('size')
            if type(size) is not int or size<0:errors['INVALID_SIZE']+=1;continue
            if time.monotonic()>=deadline or size>MAX_FILE or total+size>MAX_BYTES or attempts>=MAX_FILES or token_count>=MAX_TOKENS:
                skips['SCAN_BUDGET']+=1;continue
            total+=size;attempts+=1
            try:
                raw=pinned_blob(root,row)
                remaining=deadline-time.monotonic()
                if remaining<=0:skips['SCAN_BUDGET']+=1;continue
                tokens=lex(language,raw,timeout=min(5,remaining))
                if token_count+len(tokens)>MAX_TOKENS:skips['TOKEN_BUDGET']+=1;continue
                token_count+=len(tokens);counts[language]+=1
                docs.append(Document(src['repo'],path,language,bool(protection(src['repo'],path,protect)),tokens))
            except (AuditError,ValueError,OSError,UnicodeError,RecursionError):errors['PINNED_READ_OR_LEXER_FAILED']+=1
    exact=compare(docs);relaxed=compare(docs,normalized=True) if normalized else None
    partial=bool(errors or skips or exact['limited'] or (relaxed and relaxed['limited']))
    return {'version':'2.3.0','mode':'READ_ONLY','status':'PARTIAL' if partial else 'COMPLETE_WITHIN_DECLARED_SCOPE','files_attempted':attempts,'files_lexed':len(docs),'language_counts':dict(sorted(counts.items())),'bytes_budgeted':total,'tokens':token_count,'skipped':dict(skips),'errors':dict(errors),'exact':exact,'normalized':relaxed,'deletions':0,'limitations':['Lexical heuristics only; no syntax validity, semantic equivalence, unused-code or safe-removal proof.','Only nine declared language pools and pinned local Git blobs; comments/whitespace ignored, including possibly meaningful whitespace.','No raw source, no target execution or network; finite budgets can reduce coverage.','Optional Pygments 2.20.0 in a resource-limited Unix child; unsupported runtime fails closed.']}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--repo',nargs=3,action='append',required=True,metavar=('LABEL','ROOT','REF'));p.add_argument('--protect-repo',action='append',default=['Checklist']);p.add_argument('--normalized',action='store_true');a=p.parse_args(argv)
    try:
        sources=[];roots={}
        for label,root,ref in a.repo:
            commit,tree=local_tree(root,ref);sources.append({'repo':label,'commit':commit,'tree':tree});roots[label]=Path(root).resolve()
        result=scan(sources,roots,a.protect_repo,a.normalized);print(json.dumps(result,indent=2,ensure_ascii=True));return 2 if result['status']=='PARTIAL' else 0
    except (AuditError,ValueError,OSError,UnicodeError,RecursionError) as exc:
        print(json.dumps({'status':'BLOCKED','error':str(exc) if isinstance(exc,AuditError) else 'INPUT_OR_IO_ERROR'}),file=sys.stderr);return 2

if __name__=='__main__':raise SystemExit(main())
