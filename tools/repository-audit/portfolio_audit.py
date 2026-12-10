#!/usr/bin/env python3
"""Read-only bounded multi-batch lexical review over explicitly pinned local Git repositories.

The temporary index spans all batches. Results are fixed token-window review signals, not
independent clones, semantic equivalence, a safe-removal decision or a durable resume store.
No checkout, target execution, network acquisition or raw source output.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import sqlite3
import sys
import tempfile
import time
from duplicate_audit import AuditError, local_tree, protection, require
from extended_audit import metadata, pinned_blob, sensitive, MAX_FILE
from multilingual_audit import LANGUAGES, lex, WINDOW, MIN_LINES

VERSION = '2.3.0'
MAX_FILES = 2000
MAX_BYTES = 24 * 1024 * 1024
MAX_WINDOWS = 2_000_000
MAX_SCAN_SECONDS = 510
MAX_COMPARE_SECONDS = 60
MAX_DB_BYTES = 512 * 1024 * 1024
MAX_SAMPLES = 12
SAFE_REASONS = {'LEXER_VERSION_MISMATCH','LEXER_INPUT_INVALID','LEXER_UNRECOGNIZED_INPUT',
                'LEXER_TOKEN_LIMIT','LEXER_INCOMPLETE_INPUT','LEXER_ARGUMENTS','LEXER_PACKAGE_MISSING',
                'LEXER_ENCODING_ERROR','LEXER_PROCESS_BLOCKED','LEXER_OUTPUT_INVALID',
                'BLOB_SIZE_MISMATCH','BLOB_HASH_MISMATCH','GIT_READ_FAILED'}


def file_scope(specs, protected_repos):
    require(0 < len(specs) <= 100, 'INVALID_SOURCE_COUNT')
    sources, roots = [], {}
    for label, root, ref in specs:
        require(isinstance(label, str) and label.casefold() not in {r.casefold() for r in roots}, 'DUPLICATE_REPOSITORY_LABEL')
        commit, tree = local_tree(root, ref)
        sources.append({'repo':label,'commit':commit,'tree':tree})
        roots[label] = Path(root).resolve(strict=True)
    metadata(sources, protected_repos)  # Full source/tree identity and path validation.
    protect = {r.casefold() for r in protected_repos}
    files, excluded = [], Counter()
    for src in sorted(sources, key=lambda s:s['repo'].casefold()):
        for row in sorted(src['tree']['tree'], key=lambda x:x['path']):
            path = row['path']; lang = LANGUAGES.get(PurePosixPath(path).suffix.lower())
            if row['mode'] not in {'100644','100755'}: excluded['non_regular'] += 1; continue
            if sensitive(path): excluded['sensitive_name'] += 1; continue
            if not lang: excluded['unsupported_extension'] += 1; continue
            require(type(row.get('size')) is int and row['size'] >= 0, 'INVALID_FILE_SIZE')
            parts = {p.casefold() for p in path.split('/')[:-1]}
            hint = 'GENERATED_OR_VENDOR_CANDIDATE' if parts & {'build','dist','generated','vendor','node_modules'} or path.lower().endswith(('.min.js','.min.css')) else 'UNCLASSIFIED'
            files.append({'repo':src['repo'],'commit':src['commit'],'tree':src['tree']['sha'],
                          'path':path,'blob':row['sha'],'bytes':row['size'],'mode':row['mode'],
                          'language':lang,'protection':list(protection(src['repo'],path,protect)), 'artifact_hint':hint})
    return sorted(sources,key=lambda x:x['repo'].casefold()), roots, files, dict(excluded)


def token_windows(tokens):
    strict = [bytes.fromhex(t[0]) for t in tokens]
    relaxed = [bytes.fromhex(t[1]) for t in tokens]
    for i in range(len(tokens)-WINDOW+1):
        a,b = tokens[i][2],tokens[i+WINDOW-1][3]
        if b-a+1 >= MIN_LINES:
            yield (hashlib.sha256(b''.join(strict[i:i+WINDOW])).digest(),
                   hashlib.sha256(b''.join(relaxed[i:i+WINDOW])).digest(),i,a,b)


def make_index(db):
    db.execute('PRAGMA temp_store=FILE')
    page = db.execute('PRAGMA page_size').fetchone()[0]
    db.execute('PRAGMA max_page_count='+str(MAX_DB_BYTES//page))
    db.executescript('CREATE TABLE documents(id INTEGER PRIMARY KEY,repo TEXT,path TEXT,lang TEXT,batch INTEGER,protected INTEGER); CREATE TABLE windows(doc INTEGER,strict BLOB,norm BLOB,pos INTEGER,l1 INTEGER,l2 INTEGER);')


def add_file(db, row, tokens, remaining):
    # The lexer already has a per-file token bound; do not insert partial files.
    windows=list(token_windows(tokens))
    if len(windows)>remaining: raise AuditError('WINDOW_LIMIT')
    with db:
        doc=db.execute('INSERT INTO documents(repo,path,lang,batch,protected) VALUES(?,?,?,?,?)',
                       (row['repo'],row['path'],row['language'],row['batch'],int(bool(row['protection'])))).lastrowid
        db.executemany('INSERT INTO windows VALUES(?,?,?,?,?,?)',((doc,*w) for w in windows))
    return len(windows)


def compare_index(db, normalized):
    col='norm' if normalized else 'strict'
    extra=' AND COUNT(DISTINCT w.strict)>1' if normalized else ''
    sql=f'''SELECT d.lang,w.{col} AS fp,COUNT(*) AS n,COUNT(DISTINCT w.doc) AS files,
      COUNT(DISTINCT d.repo) AS repos,COUNT(DISTINCT d.batch) AS batches,MAX(d.protected) AS protected
      FROM windows w JOIN documents d ON d.id=w.doc GROUP BY d.lang,w.{col}
      HAVING (COUNT(DISTINCT w.doc)>1 OR MAX(w.pos)-MIN(w.pos)>={WINDOW}){extra}'''
    rows=db.execute(f'SELECT lang,COUNT(*),SUM(n),SUM(repos>1),SUM(batches>1),SUM(protected=0) FROM ({sql}) GROUP BY lang ORDER BY lang').fetchall()
    samples=[]
    for lang,fp,n,files,repos,batches,protected in db.execute(f'SELECT * FROM ({sql}) ORDER BY protected,repos DESC,batches DESC,n DESC,lang,fp LIMIT {MAX_SAMPLES}'):
        members=db.execute(f'SELECT d.repo,d.path,w.l1,w.l2,d.batch,d.protected FROM windows w JOIN documents d ON d.id=w.doc WHERE d.lang=? AND w.{col}=? ORDER BY d.repo,d.path,w.pos LIMIT 5',(lang,fp)).fetchall()
        samples.append({'language':lang,'fingerprint':fp.hex(),'occurrences':n,'files':files,'repositories':repos,'batches':batches,
                        'status':'PRESERVE_PROTECTED' if protected else 'REVIEW_ONLY',
                        'members':[{'repo':r,'path':p,'start_line':l,'end_line':h,'batch':b,'protected':bool(q)} for r,p,l,h,b,q in members]})
    return {'kind':'NORMALIZED_WINDOW_HEURISTIC' if normalized else 'EXACT_TOKEN_WINDOW_HASH',
            'by_language':[{'language':l,'window_groups':g,'occurrences':n,'cross_repository_groups':c,'cross_batch_groups':b,'all_unprotected_groups':a} for l,g,n,c,b,a in rows],
            'samples':samples,'samples_are_bounded':True}


def audit(specs, protected_repos=('Checklist',), batch_size=40, normalized=False):
    require(type(batch_size) is int and 1<=batch_size<=80,'INVALID_BATCH_SIZE')
    sources,roots,files,excluded=file_scope(specs,protected_repos)
    policy={'version':VERSION,'method':'pinned_git_token_windows','window':WINDOW,'minimum_lines':MIN_LINES,
            'lexer_version':'2.20.0','protected_repos':sorted({x.casefold() for x in protected_repos}),
            'batch_size':batch_size,'normalized':bool(normalized),'limits':{'files':MAX_FILES,'bytes':MAX_BYTES,'windows':MAX_WINDOWS,
            'scan_seconds':MAX_SCAN_SECONDS,'compare_seconds':MAX_COMPARE_SECONDS,'database_bytes':MAX_DB_BYTES,'file_bytes':MAX_FILE}}
    scope=hashlib.sha256(json.dumps({'policy':policy,'files':files,'sources':[(s['repo'],s['commit'],s['tree']['sha']) for s in sources]},sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()
    start=time.monotonic();deadline=start+MAX_SCAN_SECONDS;attempted=bytes_read=window_count=0
    reasons=Counter();languages=Counter();batches={};comparison={};status='PARTIAL'
    with tempfile.TemporaryDirectory(prefix='repo-lex-index-') as d:
        db=sqlite3.connect(Path(d)/'index.sqlite')
        try:
            make_index(db)
            for i,row in enumerate(files):
                batch=i//batch_size+1;row['batch']=batch
                b=batches.setdefault(batch,{'batch':batch,'eligible':0,'lexed':0,'blocked':0});b['eligible']+=1
                reason=None
                if row['bytes']>MAX_FILE:reason='FILE_SIZE_LIMIT'
                elif time.monotonic()>=deadline:reason='TIME_LIMIT'
                elif attempted>=MAX_FILES:reason='FILE_COUNT_LIMIT'
                elif bytes_read+row['bytes']>MAX_BYTES:reason='BYTE_LIMIT'
                elif window_count>=MAX_WINDOWS:reason='WINDOW_LIMIT'
                else:
                    attempted+=1;bytes_read+=row['bytes']
                    try:
                        raw=pinned_blob(roots[row['repo']],{'sha':row['blob'],'size':row['bytes']})
                        remaining=deadline-time.monotonic()
                        if remaining<=0:raise AuditError('TIME_LIMIT')
                        tokens=lex(row['language'],raw,timeout=min(5,remaining))
                        if time.monotonic()>=deadline:raise AuditError('TIME_LIMIT')
                        window_count+=add_file(db,row,tokens,MAX_WINDOWS-window_count)
                    except AuditError as e:reason=str(e) if str(e) in SAFE_REASONS|{'TIME_LIMIT','WINDOW_LIMIT'} else 'READ_OR_LEXER_FAILED'
                    except (ValueError,OSError,UnicodeError,RecursionError):reason='READ_OR_LEXER_FAILED'
                    except sqlite3.Error:reason='INDEX_STORAGE_BLOCKED'
                if reason:
                    row.update(status='BLOCKED',reason=reason);reasons[reason]+=1;b['blocked']+=1
                else:
                    row.update(status='LEXED',reason=None);languages[row['language']]+=1;b['lexed']+=1
            compare_deadline=time.monotonic()+MAX_COMPARE_SECONDS
            db.set_progress_handler(lambda:int(time.monotonic()>=compare_deadline),10000)
            try:
                comparison['exact']=compare_index(db,False)
                if normalized:comparison['normalized']=compare_index(db,True)
                comparison['status']='COMPLETE_INDEXED_SCOPE'
            except sqlite3.Error:comparison['status']='BLOCKED_COMPARISON_LIMIT_OR_STORAGE'
            status='COMPLETE_WITHIN_DECLARED_SCOPE' if not reasons and comparison['status']=='COMPLETE_INDEXED_SCOPE' else 'PARTIAL'
        finally:db.close()
    return {'version':VERSION,'mode':'READ_ONLY','status':status,'scope_sha256':scope,'policy':policy,
            'sources':[{'repo':s['repo'],'commit':s['commit'],'tree':s['tree']['sha']} for s in sources],
            'eligible':len(files),'lexed':sum(languages.values()),'blocked':sum(reasons.values()),'attempted':attempted,
            'excluded':excluded,'language_counts':dict(languages),'reasons':dict(reasons),'batches':list(batches.values()),
            'files':files,'windows':window_count,'comparison':comparison,'deletions':0,
            'limitations':['Private report; do not commit paths or fingerprints to public repositories.',
                           'Fixed overlapping token windows; counts are not independent clones, safe removal, syntax validity or semantic equality.',
                           'Hash matches are candidates; inspect original source and verify relevant behavior before refactoring.',
                           'Only supported tracked blobs at pinned commits. No checkout, network fetch or target execution. Python AST remains separate.',
                           'The temporary index compares across every processed batch in this invocation; no durable cross-run resume claim.']}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',nargs=3,action='append',required=True,metavar=('LABEL','ROOT','REF'))
    p.add_argument('--protect-repo',action='append',default=['Checklist']);p.add_argument('--batch-size',type=int,default=40);p.add_argument('--normalized',action='store_true');a=p.parse_args(argv)
    try:
        r=audit(a.repo,a.protect_repo,a.batch_size,a.normalized);print(json.dumps(r,indent=2,ensure_ascii=True));return 0 if r['status']=='COMPLETE_WITHIN_DECLARED_SCOPE' else 2
    except (AuditError,OSError,ValueError,sqlite3.Error):print('{"status":"BLOCKED","error":"INVALID_OR_UNAVAILABLE_SCOPE"}',file=sys.stderr);return 2
if __name__=='__main__':raise SystemExit(main())
