import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from duplicate_audit import AuditError
from multilingual_audit import lex
from portfolio_audit import audit, add_file, make_index, compare_index
from test_duplicate_audit import git
from test_multilingual_audit import sample, fake_doc


class PortfolioTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    def repo(self,label,files):
        root=self.root/label;root.mkdir()
        git(root,'init','-q');git(root,'config','user.name','QA');git(root,'config','user.email','qa@example.invalid')
        for path,raw in files.items():
            p=root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        git(root,'add','.');git(root,'commit','-qm','synthetic fixture');return root

    def test_cross_batch_and_repository(self):
        a=self.repo('a',{'a.js':sample('js')});b=self.repo('b',{'b.js':sample('js')})
        r=audit([('a',a,'HEAD'),('b',b,'HEAD')],batch_size=1)
        self.assertEqual(r['status'],'COMPLETE_WITHIN_DECLARED_SCOPE');self.assertEqual(r['eligible'],2);self.assertEqual(r['lexed'],2)
        row=r['comparison']['exact']['by_language'][0]
        self.assertGreater(row['cross_batch_groups'],0);self.assertEqual(row['cross_batch_groups'],row['cross_repository_groups'])
        self.assertEqual([f['batch'] for f in r['files']],[1,2]);self.assertEqual(r['deletions'],0)
        self.assertEqual(git(a,'status','--porcelain'),'');self.assertEqual(git(b,'status','--porcelain'),'')

    def test_scope_hash_is_input_order_invariant(self):
        a=self.repo('a',{'a.js':sample('js')});b=self.repo('b',{'b.js':sample('js')})
        x=audit([('a',a,'HEAD'),('b',b,'HEAD')],batch_size=1)
        y=audit([('b',b,'HEAD'),('a',a,'HEAD')],batch_size=1)
        self.assertEqual(x,y)

    def test_pinned_and_sensitive_exclusions(self):
        a=self.repo('a',{'a.js':sample('js'),'secret.js':b'private marker','readme.md':b'not script'})
        (a/'a.js').write_bytes(b'throw 5');(a/'untracked.js').write_bytes(sample('js'));before=git(a,'status','--porcelain')
        r=audit([('a',a,'HEAD')]);self.assertEqual(r['eligible'],1);self.assertEqual(r['lexed'],1)
        self.assertEqual(r['excluded']['sensitive_name'],1);self.assertNotIn('private marker',json.dumps(r));self.assertNotIn('secret.js',json.dumps(r))
        self.assertEqual(git(a,'status','--porcelain'),before)

    def test_file_count_partial(self):
        a=self.repo('a',{'a.js':sample('js'),'b.js':sample('js')})
        with patch('portfolio_audit.MAX_FILES',1):r=audit([('a',a,'HEAD')],batch_size=1)
        self.assertEqual(r['status'],'PARTIAL');self.assertEqual(r['reasons'],{'FILE_COUNT_LIMIT':1});self.assertEqual(r['eligible'],r['lexed']+r['blocked'])
        self.assertEqual(r['files'][1]['status'],'BLOCKED')

    def test_oversize_not_read(self):
        a=self.repo('a',{'large.js':b'x'*262145,'small.js':sample('js')})
        r=audit([('a',a,'HEAD')]);self.assertEqual(r['reasons']['FILE_SIZE_LIMIT'],1);self.assertEqual(r['attempted'],1)
        self.assertEqual(r['files'][0]['bytes'],262145)

    def test_encoding_reason(self):
        a=self.repo('a',{'bad.js':b'\xff'})
        r=audit([('a',a,'HEAD')]);self.assertEqual(r['reasons'],{'LEXER_ENCODING_ERROR':1});self.assertEqual(r['status'],'PARTIAL')

    def test_token_limit_reason(self):
        a=self.repo('a',{'large.js':b'let x = 0;\n'*5000})
        r=audit([('a',a,'HEAD')]);self.assertEqual(r['reasons'],{'LEXER_TOKEN_LIMIT':1})

    def test_time_limit_no_read(self):
        a=self.repo('a',{'a.js':sample('js')})
        with patch('portfolio_audit.MAX_SCAN_SECONDS',0),patch('portfolio_audit.pinned_blob') as reader:
            r=audit([('a',a,'HEAD')]);reader.assert_not_called()
        self.assertEqual(r['reasons'],{'TIME_LIMIT':1})

    def test_byte_limit_no_read(self):
        a=self.repo('a',{'a.js':sample('js')})
        with patch('portfolio_audit.MAX_BYTES',1),patch('portfolio_audit.pinned_blob') as reader:
            r=audit([('a',a,'HEAD')]);reader.assert_not_called()
        self.assertEqual(r['reasons'],{'BYTE_LIMIT':1})

    def test_window_limit_atomic(self):
        a=self.repo('a',{'a.js':sample('js')})
        with patch('portfolio_audit.MAX_WINDOWS',1):r=audit([('a',a,'HEAD')])
        self.assertEqual(r['windows'],0);self.assertEqual(r['lexed'],0);self.assertEqual(r['reasons'],{'WINDOW_LIMIT':1})
        self.assertEqual(r['comparison']['exact']['by_language'],[])

    def test_hash_failure(self):
        a=self.repo('a',{'a.js':sample('js')})
        with patch('portfolio_audit.pinned_blob',side_effect=AuditError('BLOB_HASH_MISMATCH')):r=audit([('a',a,'HEAD')])
        self.assertEqual(r['reasons'],{'BLOB_HASH_MISMATCH':1})

    def test_duplicate_label(self):
        a=self.repo('a',{'a.js':sample('js')})
        with self.assertRaisesRegex(AuditError,'DUPLICATE_REPOSITORY_LABEL'):audit([('a',a,'HEAD'),('A',a,'HEAD')])

    def test_generated_advisory(self):
        a=self.repo('a',{'build/a.js':sample('js'),'src/a.js':sample('js')})
        r=audit([('a',a,'HEAD')]);self.assertEqual(r['files'][0]['artifact_hint'],'GENERATED_OR_VENDOR_CANDIDATE');self.assertEqual(r['eligible'],2)

    def test_protected_and_normalized(self):
        a=self.repo('a',{'legacy/a.js':sample('js'),'b.js':sample('js')})
        r=audit([('a',a,'HEAD')],batch_size=1,normalized=True)
        self.assertTrue(all(x['status']=='PRESERVE_PROTECTED' for x in r['comparison']['exact']['samples'] if x['files']>1))
        self.assertEqual(r['comparison']['normalized']['by_language'],[])

    def test_compare_failure_partial(self):
        a=self.repo('a',{'a.js':sample('js')})
        with patch('portfolio_audit.compare_index',side_effect=sqlite3.OperationalError('interrupt')):r=audit([('a',a,'HEAD')])
        self.assertEqual(r['status'],'PARTIAL');self.assertEqual(r['lexed'],1);self.assertEqual(r['comparison']['status'],'BLOCKED_COMPARISON_LIMIT_OR_STORAGE')

    def test_database_failure_partial(self):
        a=self.repo('a',{'a.js':sample('js')})
        with patch('portfolio_audit.add_file',side_effect=sqlite3.OperationalError('storage')):r=audit([('a',a,'HEAD')])
        self.assertEqual(r['reasons'],{'INDEX_STORAGE_BLOCKED':1});self.assertEqual(r['status'],'PARTIAL')

    def test_python_pool(self):
        raw=b'def calculate(x):\n'+b'    x = (x * 3) + 2\n'*8+b'    return x\n'
        a=self.repo('a',{'a.py':raw,'b.py':raw})
        r=audit([('a',a,'HEAD')],batch_size=1);self.assertEqual(r['language_counts'],{'python':2});self.assertGreater(r['comparison']['exact']['by_language'][0]['cross_batch_groups'],0)

    def test_normalized_only_cross_batch(self):
        db=sqlite3.connect(':memory:');self.addCleanup(db.close);make_index(db)
        for i,doc in enumerate([fake_doc('a.js'),fake_doc('b.js',change=20)],1):
            add_file(db,{'repo':'r','path':doc.path,'language':'js','batch':i,'protection':[]},doc.tokens,100)
        exact=compare_index(db,False);normalized=compare_index(db,True)
        self.assertEqual(exact['by_language'],[]);self.assertGreater(normalized['by_language'][0]['cross_batch_groups'],0)

    def test_invalid_batch_size(self):
        for size in (0,81,True):
            with self.assertRaises(AuditError):audit([],batch_size=size)

    def test_unknown_worker_error_sanitized(self):
        with patch('multilingual_audit.subprocess.run',return_value=subprocess.CompletedProcess([],2,b'{"status":"unexpected private text"}')):
            with self.assertRaisesRegex(AuditError,'^LEXER_PROCESS_BLOCKED$'):lex('js',b'x')


if __name__=='__main__':unittest.main()
