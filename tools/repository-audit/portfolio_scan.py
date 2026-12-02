#!/usr/bin/env python3
"""One-off public Git snapshot scan. No checkout or execution of target code."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
import hashlib, io, json, keyword, os, re, sqlite3, subprocess, sys, tempfile, time, tokenize
from duplicate_audit import local_tree, protection
from extended_audit import pinned_blob, sensitive, MAX_FILE
from multilingual_audit import LANGUAGES, lex, WINDOW, MIN_LINES

MAX_FILES=2000
MAX_BYTES=24*1024*1024
MAX_WINDOWS=4000000
MAX_SECONDS=510
LANG={**LANGUAGES,'.py':'python'}
OID=re.compile(r'[0-9a-f]{40}\Z')
NAME=re.compile(r'Yolol100/[A-Za-z0-9_.-]+\Z')


def py_tokens(raw):
    out=[]
    for t in tokenize.tokenize(io.BytesIO(raw).readline):
        if t.type in {tokenize.ENCODING,tokenize.COMMENT,tokenize.NL,tokenize.ENDMARKER}: continue
        if t.type==tokenize.ERRORTOKEN: raise ValueError('PY_TOKEN_ERROR')
        s=t.string if t.type not in {tokenize.INDENT,tokenize.DEDENT,tokenize.NEWLINE} else tokenize.tok_name[t.type]
        v=hashlib.sha256((str(t.type)+'\0'+s).encode()).hexdigest()
        n='NAME' if t.type==tokenize.NAME and not keyword.iskeyword(s) else 'LITERAL' if t.type in {tokenize.STRING,tokenize.NUMBER} else None
        out.append((v,hashlib.sha256(n.encode()).hexdigest() if n else v,max(1,t.start[0]),max(1,t.end[0])))
        if len(out)>20000: raise ValueError('PY_TOKEN_LIMIT')
    return out


def windows(tokens):
    a=[bytes.fromhex(t[0]) for t in tokens];b=[bytes.fromhex(t[1]) for t in tokens]
    for i in range(len(tokens)-WINDOW+1):
        start=tokens[i][2];end=tokens[i+WINDOW-1][3]
        if end-start+1<MIN_LINES:continue
        yield hashlib.sha256(b''.join(a[i:i+WINDOW])).digest(),hashlib.sha256(b''.join(b[i:i+WINDOW])).digest(),i,start,end


def init_db(db):
    db.executescript('CREATE TABLE docs(id INTEGER PRIMARY KEY,repo TEXT,path TEXT,protected INTEGER); CREATE TABLE w(lang TEXT,strict BLOB,norm BLOB,doc INTEGER,repo TEXT,protected INTEGER,pos INTEGER,l1 INTEGER,l2 INTEGER);')


def add_doc(db,repo,path,lang,tokens,protected,remaining):
    rows=list(windows(tokens))
    if len(rows)>remaining:raise ValueError('WINDOW_BUDGET')
    with db:
        doc=db.execute('INSERT INTO docs(repo,path,protected) VALUES(?,?,?)',(repo,path,int(protected))).lastrowid
        db.executemany('INSERT INTO w VALUES(?,?,?,?,?,?,?,?,?)',((lang,a,b,doc,repo,int(protected),p,l1,l2) for a,b,p,l1,l2 in rows))
    return len(rows)


def summarize(db):
    result={}
    for col in ('strict','norm'):
        # Group-level counts are overlapping fixed windows, not independent maximal clones.
        extra=' AND COUNT(DISTINCT strict)>1' if col=='norm' else ''
        sql=f'SELECT lang,{col} AS fingerprint,COUNT(*) AS n,COUNT(DISTINCT doc) AS files,COUNT(DISTINCT repo) AS repos,MAX(protected) AS protected FROM w GROUP BY lang,{col} HAVING (COUNT(DISTINCT doc)>1 OR MAX(pos)-MIN(pos)>={WINDOW}){extra}'
        stats=db.execute(f'SELECT lang,COUNT(*),SUM(n),SUM(repos>1),SUM(protected=0) FROM ({sql}) GROUP BY lang ORDER BY lang').fetchall()
        samples=[]
        for lang,digest,n,files,repos,protected in db.execute(f'SELECT * FROM ({sql}) WHERE protected=0 ORDER BY repos DESC,n DESC,lang,fingerprint LIMIT 8'):
            members=db.execute(f'SELECT d.repo,d.path,w.l1,w.l2 FROM w JOIN docs d ON w.doc=d.id WHERE w.lang=? AND w.{col}=? ORDER BY d.repo,d.path,w.pos LIMIT 5',(lang,digest)).fetchall()
            samples.append({'language':lang,'occurrences':n,'files':files,'repositories':repos,'members':[{'repo':r,'path':p,'start':l,'end':h} for r,p,l,h in members]})
        result[col]={'by_language':[{'language':l,'window_groups':g,'occurrences':n,'cross_repo_groups':c,'all_active_groups':a} for l,g,n,c,a in stats],'review_samples':samples}
    return result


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


def run(items,base):
    start=time.monotonic();db=sqlite3.connect(base/'windows.sqlite');init_db(db)
    details=[];errors=Counter();languages=Counter();eligible=attempted=read_bytes=window_count=0
    with ThreadPoolExecutor(max_workers=6) as pool:
        jobs=[pool.submit(get_root,item,base) for item in items]
        for item,job in zip(items,jobs):
            info={'repository':item['repository'],'commit':item['commit'],'tree':item['tree'],'eligible':0,'lexed':0,'errors':{}}
            issues=Counter()
            try:root,tree=job.result()
            except Exception:issues['SOURCE_FETCH_OR_PIN_FAILED']+=1;errors.update(issues);info['errors']=dict(issues);details.append(info);continue
            for row in tree['tree']:
                path=row['path'];lang=LANG.get(PurePosixPath(path).suffix.lower())
                if not lang or row['mode'] not in {'100644','100755'} or sensitive(path):continue
                eligible+=1;info['eligible']+=1
                size=row.get('size',-1)
                if size<0 or size>MAX_FILE:issues['FILE_SIZE_LIMIT']+=1;continue
                if attempted>=MAX_FILES or read_bytes+size>MAX_BYTES or time.monotonic()-start>=MAX_SECONDS:issues['RUN_BUDGET']+=1;continue
                attempted+=1;read_bytes+=size
                try:
                    raw=pinned_blob(root,row);tokens=py_tokens(raw) if lang=='python' else lex(lang,raw)
                    window_count+=add_doc(db,item['repository'],path,lang,tokens,bool(protection(item['repository'],path,{'checklist'})),MAX_WINDOWS-window_count)
                    info['lexed']+=1;languages[lang]+=1
                except Exception:issues['FILE_READ_LEX_OR_WINDOW_BLOCKED']+=1
            errors.update(issues);info['errors']=dict(issues);details.append(info)
    db.execute('CREATE INDEX w_strict ON w(lang,strict)');db.execute('CREATE INDEX w_norm ON w(lang,norm)')
    matches=summarize(db);db.close()
    return {'version':'2.2.0-portfolio-probe','status':'PARTIAL' if errors else 'COMPLETE_WITHIN_SCOPE','scope':'public pinned Git snapshots only; fixed 40-token windows spanning 5 lines; no target execution','repositories':len(items),'eligible':eligible,'attempted':attempted,'lexed':sum(languages.values()),'language_counts':dict(languages),'bytes_budgeted':read_bytes,'windows':window_count,'errors':dict(errors),'sources':details,'matches':matches,'deletions':0}


def main():
    items=json.loads(Path(sys.argv[1]).read_text());assert len(items)==36 and len({i['repository'] for i in items})==36
    with tempfile.TemporaryDirectory(prefix='portfolio-audit-') as d:
        report=run(items,Path(d));Path(sys.argv[2]).write_text(json.dumps(report,separators=(',',':')))

if __name__=='__main__':main()
