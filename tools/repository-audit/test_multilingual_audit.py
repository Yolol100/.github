import hashlib
import importlib.metadata
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from duplicate_audit import AuditError, local_tree
from multilingual_audit import Document, compare, lex, scan
from test_duplicate_audit import git

SAMPLES = {
    'php': ('<?php\nfunction calc($x) {\n', '    $x = ($x * 3) + 2;\n', '    return $x;\n}'),
    'js': ('function calc(x) {\n', '    x = (x * 3) + 2;\n', '    return x;\n}'),
    'ts': ('function calc(x: number): number {\n', '    x = (x * 3) + 2;\n', '    return x;\n}'),
    'jsx': ('function calc(x) {\n', '    x = (x * 3) + 2;\n', '    return <div>{x}</div>;\n}'),
    'tsx': ('function calc(x: number) {\n', '    x = (x * 3) + 2;\n', '    return <div>{x}</div>;\n}'),
    'lua': ('local function calc(x)\n', '    x = (x * 3) + 2\n', '    return x\nend'),
    'bash': ('calc() {\n', '    x=$((x * 3 + 2))\n', '    echo "$x"\n}'),
    'powershell': ('function calc {\nparam($x)\n', '    $x = ($x * 3) + 2\n', '    return $x\n}'),
}

def sample(language):
    a,b,c=SAMPLES[language]
    return (a+b*8+c).encode()

def fake_doc(path, language='js', protected=False, change=None):
    tokens=[]
    for i in range(50):
        s=hashlib.sha256(str(i if change!=i else 1000+i).encode()).hexdigest()
        tokens.append((s,hashlib.sha256(str(i).encode()).hexdigest(),i//8+1,i//8+1))
    return Document('r',path,language,protected,tuple(tokens))

class CompareTests(unittest.TestCase):
    def test_exact(self):
        r=compare([fake_doc('a.js'),fake_doc('b.js')]);self.assertEqual(len(r['findings']),1);self.assertEqual(r['findings'][0]['tokens'],50)
    def test_normalized(self):
        r=compare([fake_doc('a.js'),fake_doc('b.js',change=20)],True);self.assertEqual(r['findings'][0]['kind'],'LEXICAL_NORMALIZED_HEURISTIC')
    def test_no_double_count(self):
        self.assertFalse(compare([fake_doc('a.js'),fake_doc('b.js')],True)['findings'])
    def test_languages_separate(self):
        self.assertFalse(compare([fake_doc('a.js'),fake_doc('b.php','php')])['findings'])
    def test_protected(self):
        self.assertEqual(compare([fake_doc('a.js'),fake_doc('legacy/b.js',protected=True)])['findings'][0]['status'],'PRESERVE_PROTECTED')
    def test_pairs_bounded(self):
        self.assertTrue(compare([fake_doc('a.js'),fake_doc('b.js')],pair_limit=0)['limited'])
    def test_extension_bounded(self):
        self.assertTrue(compare([fake_doc('a.js'),fake_doc('b.js')],extension_limit=1)['limited'])
    def test_findings_bounded(self):
        self.assertTrue(compare([fake_doc('a.js'),fake_doc('b.js')],finding_limit=0)['limited'])
    def test_single_file_self_overlap(self):
        self.assertFalse(compare([fake_doc('a.js')])['findings'])
    def test_timeout(self):
        with patch('multilingual_audit.subprocess.run',side_effect=subprocess.TimeoutExpired('worker',1)):
            with self.assertRaisesRegex(AuditError,'LEXER_PROCESS_BLOCKED'):lex('js',b'x')
    def test_bad_output(self):
        with patch('multilingual_audit.subprocess.run',return_value=subprocess.CompletedProcess([],0,b'{"tokens":[["bad","bad",0,0]]}')):
            with self.assertRaisesRegex(AuditError,'LEXER_OUTPUT_INVALID'):lex('js',b'x')
    def test_invalid_language(self):
        with self.assertRaises(AuditError):lex('unknown',b'x')

class LexerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Required in the dedicated pinned-lexer CI; no silently skipped integration.
        if importlib.metadata.version('Pygments') != '2.21.1':
            raise AssertionError('Expected pinned Pygments 2.21.1')
    def test_wrong_version_refuses_before_worker_spawn(self):
        with patch('multilingual_audit.distribution') as distribution, patch('multilingual_audit.subprocess.run') as worker:
            distribution.return_value.version = '2.21.0'
            with self.assertRaisesRegex(AuditError, '^LEXER_VERSION_MISMATCH$'):
                lex('js', b'const x = 1;')
            worker.assert_not_called()
    def test_worker_wrong_version_refuses_tokens(self):
        import lexer_worker
        with patch('pygments.__version__', '2.21.0'):
            with self.assertRaisesRegex(ValueError, '^LEXER_VERSION_MISMATCH$'):
                lexer_worker.run('js', b'const x = 1;')
    def test_eight_languages(self):
        for language in SAMPLES:
            with self.subTest(language=language):
                tokens=lex(language,sample(language));self.assertGreaterEqual(len(tokens),40)
                r=compare([Document('r','a',language,False,tokens),Document('r','b',language,False,tokens)])
                self.assertTrue(r['findings']);self.assertGreaterEqual(r['findings'][0]['tokens'],40)
    def test_comments_ignored(self):
        a=lex('js',sample('js'));b=lex('js',b'// synthetic comment\n'+sample('js'));self.assertEqual([x[:2] for x in a],[x[:2] for x in b]);self.assertEqual(b[0][2],a[0][2]+1)
    def test_literal_not_leaked(self):
        data=lex('js',b'const a = "a_secret_value";');self.assertNotIn('a_secret_value',json.dumps(data))
    def test_invalid_utf8(self):
        with self.assertRaises(AuditError):lex('js',b'\xff')
    def test_input_limit(self):
        with self.assertRaises(AuditError):lex('js',b'x'*262145)
    def test_real_pinned_git(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);git(p,'init','-q');git(p,'config','user.name','QA');git(p,'config','user.email','qa@example.invalid')
            (p/'a.js').write_bytes(sample('js'));(p/'b.js').write_bytes(sample('js'));(p/'secret.js').write_bytes(sample('js'))
            git(p,'add','.');git(p,'commit','-qm','base');c,t=local_tree(p)
            (p/'a.js').write_text('throw new Error("must not execute")');(p/'untracked.js').write_bytes(sample('js'));before=git(p,'status','--porcelain')
            r=scan([{'repo':'r','commit':c,'tree':t}],{'r':p},[],True)
            self.assertEqual(r['status'],'COMPLETE_WITHIN_DECLARED_SCOPE');self.assertEqual(r['files_lexed'],2);self.assertTrue(r['exact']['findings']);self.assertEqual(r['deletions'],0);self.assertEqual(git(p,'status','--porcelain'),before)
    def test_scan_time_budget(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);git(p,'init','-q');git(p,'config','user.name','QA');git(p,'config','user.email','qa@example.invalid');(p/'a.js').write_bytes(sample('js'));git(p,'add','.');git(p,'commit','-qm','base');c,t=local_tree(p)
            with patch('multilingual_audit.MAX_SCAN_SECONDS',0):
                r=scan([{'repo':'r','commit':c,'tree':t}],{'r':p},[]);self.assertEqual(r['status'],'PARTIAL');self.assertEqual(r['files_attempted'],0)
    def test_missing_root_is_partial(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);git(p,'init','-q');git(p,'config','user.name','QA');git(p,'config','user.email','qa@example.invalid');(p/'a.js').write_bytes(sample('js'));git(p,'add','.');git(p,'commit','-qm','base');c,t=local_tree(p)
            self.assertEqual(scan([{'repo':'r','commit':c,'tree':t}],{},[])['status'],'PARTIAL')

if __name__=='__main__':unittest.main()
