#!/usr/bin/env python3
"""Independent, parse-context JS comparison of the exact prior public scope."""
import collections, concurrent.futures, hashlib, json, os, re, resource, sqlite3, subprocess, sys, tempfile, time
from pathlib import Path, PurePosixPath
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from duplicate_audit import local_tree, git_read, protection, AuditError
from extended_audit import sensitive
from multilingual_audit import LANGUAGES, HEX, WINDOW
from portfolio_audit import make_index, add_file, compare_index
OID=re.compile(r'[0-9a-f]{40}\Z')
NAME=re.compile(r'Yolol100/[A-Za-z0-9_.-]+\Z')
TARGET='3369dd4d5ee6469b376103ff5e87a55e07233942'
MAX_BYTES=384*1024
MAX_TOTAL_BYTES=8*1024*1024
MAX_FILES=200
MAX_WINDOWS=1000000
MAX_SECONDS=240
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


def worker_limits():
    resource.setrlimit(resource.RLIMIT_CPU,(5,5))
def parse(raw,suffix,parser):
    script=Path(__file__).with_name('acorn-worker.cjs').resolve()
    p=subprocess.run(['node','--max-old-space-size=96',str(script),str(parser),suffix],input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'PATH':os.environ['PATH'],'LANG':'C.UTF-8'},timeout=8,check=False,preexec_fn=worker_limits)
    if len(p.stdout)>20*1024*1024:raise AuditError('PARSER_OUTPUT_LIMIT')
    try:r=json.loads(p.stdout)
    except (ValueError,UnicodeError):raise AuditError('PARSER_PROCESS_BLOCKED')
    if p.returncode!=0:
        code=r.get('status')
        raise AuditError(code if isinstance(code,str) and re.fullmatch(r'[A-Z_]{1,80}',code) else 'PARSER_PROCESS_BLOCKED')
    assert r['coverage']=='COMPLETE_TOKEN_AND_COMMENT_SPANS' and r['mode'] in {'module','script'}
    rows=r['tokens'];assert isinstance(rows,list) and len(rows)<=100000
    prev=0
    for t in rows:
        assert len(t)==4 and all(isinstance(v,str) and HEX.fullmatch(v) for v in t[:2])
        assert all(type(v) is int for v in t[2:]) and 0<t[2]<=t[3] and prev<=t[2]
        prev=t[2]
    return rows,r['mode']
def target_compare(db,doc):
    exact=db.execute('''SELECT COUNT(*) FROM (SELECT DISTINCT a.strict FROM windows a JOIN windows b ON a.strict=b.strict WHERE a.doc=? AND b.doc<>?)''',(doc,doc)).fetchone()[0]
    normalized=db.execute('''SELECT COUNT(*) FROM (SELECT DISTINCT a.norm FROM windows a JOIN windows b ON a.norm=b.norm WHERE a.doc=? AND b.doc<>? AND a.strict<>b.strict)''',(doc,doc)).fetchone()[0]
    other=db.execute('''SELECT d.repo,d.path,COUNT(DISTINCT a.strict) FROM windows a JOIN windows b ON a.strict=b.strict JOIN documents d ON d.id=b.doc WHERE a.doc=? AND b.doc<>? GROUP BY d.repo,d.path ORDER BY d.repo,d.path''',(doc,doc)).fetchall()
    return {'exact_cross_file_window_groups':exact,'normalized_cross_file_window_candidates':normalized,'exact_matching_files':[{'repo':r,'path':p,'groups':n} for r,p,n in other]}
def run(items,parser,root):
    started=time.monotonic();files=[];failures=[];counts=collections.Counter();bytes_read=0;windows=0;target_doc=None
    db=sqlite3.connect(root/'index.sqlite')
    try:
        make_index(db)
        # Previous snapshot identities stay fixed; no moving refs or credentials.
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            jobs=[pool.submit(get_root,i,root) for i in items]
            for item,job in zip(items,jobs):
                try:repo_root,tree=job.result();counts['repositories']+=1
                except Exception:failures.append({'repo':item['repository'],'reason':'SOURCE_FETCH_OR_PIN_FAILED'});continue
                for r in sorted(tree['tree'],key=lambda x:x['path']):
                    path=r['path'];suffix=PurePosixPath(path).suffix.lower()
                    if r['mode'] not in {'100644','100755'} or sensitive(path) or LANGUAGES.get(suffix)!='js':continue
                    counts['eligible']+=1
                    row={'repo':item['repository'],'commit':item['commit'],'tree':item['tree'],'path':path,'blob':r['sha'],'bytes':r['size'],'language':'js','batch':(counts['eligible']-1)//40+1,'protection':list(protection(item['repository'].split('/')[-1],path,{'checklist'}))}
                    files.append(row)
                    if r['size']>MAX_BYTES or (r['size']>262144 and r['sha']!=TARGET):reason='FILE_SIZE_LIMIT'
                    elif counts['attempted']>=MAX_FILES or bytes_read+r['size']>MAX_TOTAL_BYTES or windows>=MAX_WINDOWS or time.monotonic()-started>=MAX_SECONDS:reason='GLOBAL_LIMIT'
                    else:
                        counts['attempted']+=1;bytes_read+=r['size']
                        try:
                            raw=git_read(repo_root,['cat-file','blob',r['sha']])
                            if len(raw)!=r['size'] or hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=r['sha']:raise AuditError('BLOB_MISMATCH')
                            tokens,mode=parse(raw,suffix,parser)
                            windows+=add_file(db,row,tokens,MAX_WINDOWS-windows)
                            row.update(status='PARSED',tokens=len(tokens),mode=mode)
                            counts['parsed']+=1
                            if r['sha']==TARGET:target_doc=db.execute('SELECT id FROM documents WHERE repo=? AND path=?',(row['repo'],path)).fetchone()[0]
                            continue
                        except (AuditError,ValueError,UnicodeError,AssertionError,KeyError,TypeError,subprocess.TimeoutExpired,OSError,sqlite3.Error) as e:
                            reason=str(e) if isinstance(e,AuditError) and re.fullmatch(r'[A-Z_]{1,80}',str(e)) else 'PARSE_OR_INDEX_BLOCKED'
                    row.update(status='BLOCKED',reason=reason)
                    failures.append({'repo':row['repo'],'path':path,'reason':reason})
        assert counts['eligible']==172 or failures,'Different prior JS scope'
        db.execute('CREATE INDEX idx_exact ON windows(strict,doc)')
        db.execute('CREATE INDEX idx_norm ON windows(norm,doc)')
        deadline=time.monotonic()+60
        db.set_progress_handler(lambda:int(time.monotonic()>=deadline),10000)
        try:
            comparison={'exact':compare_index(db,False),'normalized':compare_index(db,True)}
            comparison['target']=target_compare(db,target_doc) if target_doc else {'status':'TARGET_BLOCKED'}
            comparison['status']='COMPLETE_INDEXED_SCOPE'
        except sqlite3.Error:comparison={'status':'COMPARISON_LIMIT'}
    finally:db.close()
    complete=counts['repositories']==36 and counts['parsed']==172 and not failures and comparison['status']=='COMPLETE_INDEXED_SCOPE'
    return {'status':'COMPLETE_PRIOR_PUBLIC_JS_SCOPE' if complete else 'PARTIAL','method':'Acorn 8.15.0 parse+onToken; full token/comment span coverage; 40-token windows >=5 lines','counts':dict(counts),'files':files,'failures':failures,'windows':windows,'bytes_read':bytes_read,'comparison':comparison,'seconds':round(time.monotonic()-started,2),'sources':items,'limits':{'max_file_bytes':MAX_BYTES,'max_tokens':100000,'node_heap_mib':96,'child_cpu_seconds':5,'child_timeout_seconds':8,'max_total_windows':MAX_WINDOWS,'max_total_bytes':MAX_TOTAL_BYTES},'deletions':0,'limitations':['Independent parser method; do not add counts to Pygments. Exact prior historical snapshots, not current full portfolio. JS only, excludes other languages and private repos.','Window hashes and normalized candidates do not prove independent clones, semantic equivalence or safe removal. No target code execution.']}
def main():
    items=json.loads(Path(sys.argv[1]).read_text())
    assert len(items)==36 and len({i['repository'].casefold() for i in items})==36 and not any('doctorcura' in i['repository'].casefold() for i in items)
    parser=Path(sys.argv[2]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='public-js-parse-') as d:report=run(items,parser,Path(d))
    Path(sys.argv[3]).write_text(json.dumps(report,ensure_ascii=True,separators=(',',':')))
    print(json.dumps({'status':report['status'],'counts':report['counts'],'windows':report['windows'],'failures':len(report['failures']),'comparison':report['comparison']['status']},separators=(',',':')))
if __name__=='__main__':main()
