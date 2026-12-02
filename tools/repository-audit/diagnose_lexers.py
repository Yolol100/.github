#!/usr/bin/env python3
"""Diagnose skipped pinned public blobs without weakening lexer limits."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import distribution
from pathlib import Path, PurePosixPath
import hashlib, json, os, re, subprocess, sys, tempfile
from duplicate_audit import AuditError, protection
from extended_audit import pinned_blob, sensitive, MAX_FILE
from multilingual_audit import lex
from portfolio_scan import LANG, py_tokens, get_root
TARGETS={'Ultracache-pro','translatewordpress','Content-Sync-Manager','soocool-for-woocommerce','KeystoneLens','Designchecker','Checklist'}
DEBUG='''import resource,runpy,sys,re
resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,)*2)
resource.setrlimit(resource.RLIMIT_CPU,(3,3))
sys.path.append(sys.argv[2])
try:
    runpy.run_path(sys.argv[1])['run'](sys.argv[3],sys.stdin.buffer.read(262145))
    print('OK')
except (ValueError,UnicodeError,ImportError,OSError,MemoryError,RecursionError) as e:
    code=str(e)
    print(code if re.fullmatch(r'LEXER_[A-Z_]+',code) else type(e).__name__)
'''


def reason(lang,raw):
    if lang=='python':return 'PYTHON_TOKENIZATION_BLOCKED'
    try:
        lib=str(Path(distribution('Pygments').locate_file('')).resolve())
        worker=str(Path(__file__).with_name('lexer_worker.py').resolve())
        p=subprocess.run([sys.executable,'-I','-S','-B','-c',DEBUG,worker,lib,lang],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,env={'LANG':'C.UTF-8'})
        value=p.stdout.decode('ascii').strip()
        return value if p.returncode==0 and re.fullmatch(r'(?:LEXER_[A-Z_]+|[A-Za-z]+Error|OK)',value) else 'DEBUG_PROCESS_BLOCKED'
    except (OSError,ValueError,subprocess.TimeoutExpired):return 'DEBUG_PROCESS_BLOCKED'


def line_windows(raw,lang):
    lines=[(i+1,s.strip()) for i,s in enumerate(raw.decode('utf-8-sig').splitlines()) if s.strip()]
    for i in range(len(lines)-5):
        text='\n'.join(x[1] for x in lines[i:i+6])
        if len(text)<80:continue
        yield hashlib.sha256((lang+'\0'+text).encode()).hexdigest(),lines[i][0],lines[i+5][0]


def run(items,base):
    failures=[];seen=defaultdict(list);counts=Counter();fallback=set();seen_count=0;limit=False
    with ThreadPoolExecutor(max_workers=6) as pool:
        for item,job in zip(items,[pool.submit(get_root,item,base) for item in items]):
            repo=item['repository'];counts['repos']+=1
            try:root,tree=job.result()
            except Exception:failures.append({'repo':repo,'reason':'SOURCE_FETCH_OR_PIN_FAILED'});continue
            for row in tree['tree']:
                path=row['path'];lang=LANG.get(PurePosixPath(path).suffix.lower())
                if not lang or row['mode'] not in {'100644','100755'} or sensitive(path):continue
                counts['eligible']+=1
                if row['size']>MAX_FILE:failures.append({'repo':repo,'path':path,'blob':row['sha'],'bytes':row['size'],'reason':'FILE_SIZE_LIMIT'});continue
                try:raw=pinned_blob(root,row)
                except Exception:failures.append({'repo':repo,'path':path,'blob':row['sha'],'reason':'PINNED_READ_FAILED'});continue
                try:
                    py_tokens(raw) if lang=='python' else lex(lang,raw)
                    counts['lexed']+=1
                except Exception:
                    failures.append({'repo':repo,'path':path,'blob':row['sha'],'bytes':row['size'],'reason':reason(lang,raw)});fallback.add((repo,path))
                try:
                    for fp,l,h in line_windows(raw,lang):
                        if seen_count>=500000:limit=True;break
                        seen[fp].append((repo,path,l,h,bool(protection(repo,path,{'checklist'}))));seen_count+=1
                    counts['line_scanned']+=1
                except (ValueError,UnicodeError):counts['line_blocked']+=1
    groups=[]
    for g in seen.values():
        if not any((r,p) in fallback for r,p,_,_,_ in g):continue
        distinct=len({(r,p) for r,p,_,_,_ in g})>1
        if not distinct:continue
        groups.append(g)
    return {'status':'PARTIAL' if failures or limit else 'COMPLETE_WITHIN_SCOPE','counts':dict(counts),'failures':failures,'line_windows':seen_count,'line_comparison_limited':limit,'fallback_cross_file_window_groups':len(groups),'fallback_samples':[g[:4] for g in sorted(groups,key=lambda g:(-len(g),g[0]))[:10]],'limitations':['Supplemental six trimmed nonblank line comparison within seven affected public repositories only; not a replacement for lexical analysis.','No lexer limits were relaxed; oversized blobs remain excluded.'],'deletions':0}


def main():
    items=[x for x in json.loads(Path(sys.argv[1]).read_text()) if x['repository'].split('/')[-1] in TARGETS]
    assert len(items)==7
    with tempfile.TemporaryDirectory(prefix='portfolio-diag-') as d:
        result=run(items,Path(d));Path(sys.argv[2]).write_text(json.dumps(result,separators=(',',':')))

if __name__=='__main__':main()
