#!/usr/bin/env python3
"""One-off exact large public JS diagnostic. Does not change normal audit limits."""
import collections, concurrent.futures, hashlib, json, os, re, subprocess, sys, tempfile, time
from importlib.metadata import distribution
from pathlib import Path, PurePosixPath
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from duplicate_audit import local_tree, git_read, protection, AuditError
from extended_audit import pinned_blob, sensitive, MAX_FILE
from multilingual_audit import lex, LANGUAGES, HEX, WINDOW, MIN_LINES
from portfolio_audit import token_windows
OID=re.compile(r'[0-9a-f]{40}\Z')
NAME=re.compile(r'Yolol100/[A-Za-z0-9_.-]+\Z')
TARGET_REPO='Yolol100/Ultracache-pro'
TARGET_PATH='assets/admin/react/js/app/ucp-react-admin.js'
TARGET_BLOB='3369dd4d5ee6469b376103ff5e87a55e07233942'
TARGET_SIZE=352794
MAX_PROBE_BYTES=384*1024
MAX_PROBE_TOKENS=70000
MAX_TOTAL_BYTES=24*1024*1024
MAX_FILES=300
MAX_WINDOWS=2_000_000
MAX_SECONDS=120
GAPS={
 'Yolol100/translatewordpress':{'build/admin/index.js':('d2e500fba0b372bd9d5cbab58e4cd84f624e5fb6',163359)},
 'Yolol100/soocool-for-woocommerce':{'assets/build/admin.js':('d170e27009a9f05cbd10d75797f9010ea2c4a556',133600)},
 'Yolol100/Designchecker':{'legacy/checklist/src/append-supplemental.js':('ea02aac8e4c30781d3fdd45ef8cb9138b02ca3de',7411),'legacy/checklist/src/checklist.js':('43ef387a5ccff9696ef9a9d3b04df2884612e9ad',22757),'legacy/checklist/test/workflow-architecture.test.js':('1707cef748e3a507bf488014381a7024c8947c80',4643)},
 'Yolol100/Checklist':{'src/append-supplemental.js':('7992e17f0dca41a263f51f4aceee98bb7a24b0f5',6790),'src/checklist.js':('43ef387a5ccff9696ef9a9d3b04df2884612e9ad',22757),'test/workflow-architecture.test.js':('1707cef748e3a507bf488014381a7024c8947c80',4643)}
}
# Only exact pinned target gets a separate byte/token budget. Same lexer,
# lexical rules, 256 MiB AS and 3 CPU seconds as production. No raw output.
LARGE_WORKER=r'''
import hashlib,json,resource,runpy,sys
resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,)*2)
resource.setrlimit(resource.RLIMIT_CPU,(3,3))
raw=sys.stdin.buffer.read(384*1024+1)
allowed={'3369dd4d5ee6469b376103ff5e87a55e07233942':352794,'d2e500fba0b372bd9d5cbab58e4cd84f624e5fb6':163359,'d170e27009a9f05cbd10d75797f9010ea2c4a556':133600}
digest=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
if allowed.get(digest)!=len(raw):
    print('{"status":"TARGET_IDENTITY_MISMATCH"}');sys.exit(2)
sys.path.append(sys.argv[2])
run=runpy.run_path(sys.argv[1])['run']
run.__globals__['MAX_BYTES']=384*1024
run.__globals__['MAX_TOKENS']=70000
try:
    tokens=run('js',raw)
    print(json.dumps({'tokens':tokens,'cpu_seconds':resource.getrusage(resource.RUSAGE_SELF).ru_utime,'peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss},separators=(',',':')))
except (ValueError,UnicodeError,MemoryError,RecursionError) as e:
    s=str(e)
    print(json.dumps({'status':s if s in {'LEXER_UNRECOGNIZED_INPUT','LEXER_TOKEN_LIMIT','LEXER_INCOMPLETE_INPUT','LEXER_VERSION_MISMATCH'} else 'LEXER_BLOCKED'}));sys.exit(2)
'''
def get_root(item,base):
    repo,commit,tree=(item[k] for k in ('repository','commit','tree'))
    if not NAME.fullmatch(repo) or repo.endswith(('/doctorcura-core','/doctorcura-ui')) or not OID.fullmatch(commit) or not OID.fullmatch(tree):raise ValueError('INVALID_PUBLIC_SCOPE')
    root=base/repo.split('/')[-1];root.mkdir()
    env={k:v for k,v in os.environ.items() if not k.startswith('GIT_') and k not in {'GH_TOKEN','GITHUB_TOKEN'}}
    env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT='0',GIT_NO_REPLACE_OBJECTS='1',GIT_OPTIONAL_LOCKS='0',GIT_LFS_SKIP_SMUDGE='1')
    def git(*args):
        p=subprocess.run(['git','-C',str(root),'-c','credential.helper=','-c','core.hooksPath=/dev/null','-c','protocol.allow=never','-c','protocol.https.allow=always','-c','http.followRedirects=false',*args],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=35)
        if p.returncode:raise ValueError('GIT_FETCH_FAILED')
    git('init','--template=');git('fetch','--depth=1','--no-tags','https://github.com/'+repo+'.git',commit)
    actual,t=local_tree(root,'FETCH_HEAD')
    if actual!=commit or t['sha']!=tree:raise ValueError('PIN_MISMATCH')
    return root,t


def large_lex(raw):
    worker=Path(__file__).resolve().parents[1]/'lexer_worker.py'
    pkg=distribution('Pygments')
    assert pkg.version=='2.20.0'
    p=subprocess.run([sys.executable,'-I','-S','-B','-c',LARGE_WORKER,str(worker),str(Path(pkg.locate_file('')).resolve())],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'LANG':'C.UTF-8'},timeout=5,check=False)
    if len(p.stdout)>12*1024*1024: raise AuditError('LARGE_OUTPUT_LIMIT')
    try: r=json.loads(p.stdout)
    except ValueError: raise AuditError('LARGE_PROCESS_BLOCKED')
    if p.returncode!=0: raise AuditError(r.get('status','LARGE_PROCESS_BLOCKED'))
    rows=r['tokens']; assert isinstance(rows,list) and len(rows)<=MAX_PROBE_TOKENS
    prev=0
    for row in rows:
        assert len(row)==4 and all(isinstance(v,str) and HEX.fullmatch(v) for v in row[:2])
        assert all(type(v) is int for v in row[2:]) and 0<row[2]<=row[3] and prev<=row[2]
        prev=row[2]
    return rows,{'tokens':len(rows),'cpu_seconds':r['cpu_seconds'],'peak_rss_kib':r['peak_rss_kib']}
def line_windows(raw):
    lines=[(i+1,s.strip()) for i,s in enumerate(raw.decode('utf-8-sig').splitlines()) if s.strip()]
    for i in range(len(lines)-5):
        value='\n'.join(x[1] for x in lines[i:i+6])
        if len(value)>=80:
            yield hashlib.sha256(value.encode()).digest(),lines[i][0],lines[i+5][0]
def build_target_index(tokens,raw):
    strict,relaxed,lines={},{},{}
    self_strict=set()
    for a,b,p,l,h in token_windows(tokens):
        if a in strict and p-strict[a][0]>=WINDOW:self_strict.add(a)
        strict.setdefault(a,(p,l,h))
        relaxed.setdefault(b,(a,l,h))
    for k,l,h in line_windows(raw):lines.setdefault(k,(l,h))
    return strict,relaxed,lines,len(self_strict)
def run(items,root):
    start=time.monotonic()
    target=next(x for x in items if x['repository']==TARGET_REPO)
    targetroot,targettree=get_root(target,root)
    row=next(x for x in targettree['tree'] if x['path']==TARGET_PATH)
    assert row['sha']==TARGET_BLOB and row['size']==TARGET_SIZE and row['mode'] in {'100644','100755'}
    raw=git_read(targetroot,['cat-file','blob',TARGET_BLOB])
    assert len(raw)==TARGET_SIZE and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==TARGET_BLOB
    syntax=subprocess.run(['node','--check'],input=raw,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0
    try:tokens,large=large_lex(raw);large['status']='LEXED'
    except (AuditError,subprocess.TimeoutExpired,ValueError,AssertionError,KeyError,TypeError) as e:
        tokens=[];large={'status':'BLOCKED','reason':str(e) if isinstance(e,AuditError) and re.fullmatch(r'[A-Z_]{1,80}',str(e)) else 'LARGE_LEXER_FAILED'}
    strict,relaxed,lines,self_groups=build_target_index(tokens,raw)
    large.update({'source_sha1':TARGET_BLOB,'bytes':len(raw),'syntax_check_pass':syntax,'strict_windows':len(strict),'normalized_windows':len(relaxed),'line_windows':len(lines),'self_nonoverlapping_exact_groups':self_groups})
    counts=collections.Counter();failures=[];matches=[];receipts=[];bytes_read=0;windows=0
    def consume(item,repo_root,tree):
        nonlocal bytes_read,windows
        for r in tree['tree']:
            path=r['path']
            if item['repository']==TARGET_REPO and path==TARGET_PATH:continue
            if r['mode'] not in {'100644','100755'} or sensitive(path) or LANGUAGES.get(PurePosixPath(path).suffix.lower())!='js':continue
            expected=GAPS.get(item['repository'],{}).get(path)
            if expected is None:continue
            assert expected==(r['sha'],r['size']), 'Gap identity mismatch'
            counts['eligible']+=1
            if counts['attempted']>=MAX_FILES or bytes_read+r['size']>MAX_TOTAL_BYTES or windows>=MAX_WINDOWS or time.monotonic()-start>MAX_SECONDS:
                counts['budget_blocked']+=1;continue
            counts['attempted']+=1;bytes_read+=r['size']
            if r['size']>MAX_FILE:
                failures.append({'repo':item['repository'],'path':path,'reason':'FILE_SIZE_LIMIT'});continue
            try:blob=pinned_blob(repo_root,r)
            except Exception:failures.append({'repo':item['repository'],'path':path,'reason':'PINNED_READ_FAILED'});continue
            ex,norm,ln=set(),set(),set();samples=[]
            try:
                syntax=subprocess.run(['node','--check','--input-type=module'],input=blob,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0
                metrics={}
                try:
                    other=lex('js',blob)
                    first='NORMAL_LEXED'
                except AuditError as err:
                    first=str(err)
                    if first!='LEXER_TOKEN_LIMIT' or r['sha'] not in {'d2e500fba0b372bd9d5cbab58e4cd84f624e5fb6','d170e27009a9f05cbd10d75797f9010ea2c4a556'}:
                        receipts.append({'repo':item['repository'],'path':path,'blob':r['sha'],'bytes':r['size'],'syntax_module':syntax,'normal_status':first,'final_status':'BLOCKED'})
                        raise
                    other,metrics=large_lex(blob)
                receipts.append({'repo':item['repository'],'path':path,'blob':r['sha'],'bytes':r['size'],'syntax_module':syntax,'normal_status':first,'final_status':'LEXED','tokens':len(other),**metrics})
                for a,b,pos,l,h in token_windows(other):
                    windows+=1
                    if windows>MAX_WINDOWS:raise AuditError('WINDOW_LIMIT')
                    if a in strict:
                        ex.add(a)
                        if len(samples)<3:samples.append({'kind':'exact','target_lines':strict[a][1:],'other_lines':[l,h]})
                    if b in relaxed and a!=relaxed[b][0]:norm.add(b)
                counts['lexed']+=1
            except (AuditError,ValueError,OSError,UnicodeError,RecursionError,subprocess.TimeoutExpired) as err:
                reason=str(err) if isinstance(err,AuditError) and re.fullmatch(r'[A-Z_]{1,80}',str(err)) else 'LEXER_BLOCKED'
                failures.append({'repo':item['repository'],'path':path,'reason':reason})
            try:
                for a,l,h in line_windows(blob):
                    if a in lines:
                        ln.add(a)
                        if len(samples)<5:samples.append({'kind':'line','target_lines':lines[a],'other_lines':[l,h]})
                counts['line_scanned']+=1
            except UnicodeError:counts['line_blocked']+=1
            if ex or norm or ln:
                matches.append({'repo':item['repository'],'path':path,'exact_window_groups':len(ex),'normalized_candidates':len(norm),'line_window_groups':len(ln),'protected':bool(protection(item['repository'].split('/')[-1],path,{'checklist'})),'samples':samples})
    consume(target,targetroot,targettree);counts['repos']=1
    others=[x for x in items if x!=target]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        jobs=[pool.submit(get_root,x,root) for x in others]
        for item,job in zip(others,jobs):
            try:r,t=job.result();counts['repos']+=1
            except Exception:failures.append({'repo':item['repository'],'reason':'SOURCE_FETCH_OR_PIN_FAILED'});continue
            consume(item,r,t)
    return {'target':{'repo':TARGET_REPO,'path':TARGET_PATH,'commit':target['commit'],'tree':target['tree'],**large},'scope':items,'counts':dict(counts),'bytes_read':bytes_read,'comparison_windows':windows,'failures':failures,'matching_files':matches,'gap_receipts':receipts,'seconds':round(time.monotonic()-start,2),'limits':{'normal_file':MAX_FILE,'exact_target_only_bytes':MAX_PROBE_BYTES,'exact_target_only_tokens':MAX_PROBE_TOKENS,'child_as_mib':256,'child_cpu_seconds':3,'child_timeout_seconds':5,'total_bytes':MAX_TOTAL_BYTES,'total_files':MAX_FILES,'total_windows':MAX_WINDOWS},'deletions':0,'limitations':['Only compares one oversized public target against declared public JS-language files, not private repositories or other languages.','Fixed overlapping token and normalized window matches are review signals, not independent clones or safe-deletion proof.','Line comparison is supplemental, not a replacement for lexical coverage.','Normalized counts are candidates relative to one target representative per fingerprint.']}
def main():
    items=json.loads(Path(sys.argv[1]).read_text())
    assert len(items)==36 and len({i['repository'].casefold() for i in items})==36
    items=[i for i in items if i['repository']==TARGET_REPO or i['repository'] in GAPS]
    assert len(items)==5
    with tempfile.TemporaryDirectory(prefix='oversized-public-js-') as d:
        report=run(items,Path(d))
    assert report['counts']['eligible']==8 or report['failures'], 'Missing gap coverage'
        Path(sys.argv[2]).write_text(json.dumps(report,ensure_ascii=True,separators=(',',':')))
    print(json.dumps({'target_lex_status':report['target']['status'],'target_tokens':report['target'].get('tokens'),'target_syntax':report['target']['syntax_check_pass'],'counts':report['counts'],'matching_files':len(report['matching_files']),'failures':len(report['failures'])},separators=(',',':')))
if __name__=='__main__':main()
