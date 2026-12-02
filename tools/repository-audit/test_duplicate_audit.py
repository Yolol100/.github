import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from duplicate_audit import AuditError, main, local_tree, parse_tree, report

A='a'*40; B='b'*40; C='c'*40; D='d'*40

def row(path,sha=A,mode='100644',kind='blob',size=10):
    return dict(path=path,sha=sha,mode=mode,type=kind,size=size)
def source(repo='example', rows=None, truncated=False):
    return {'repo':repo,'commit':C,'tree':{'sha':D,'truncated':truncated,'tree':rows if rows is not None else []}}

def git(root,*args):
    return subprocess.run(['git','-C',str(root),*args],capture_output=True,check=True,text=True).stdout.strip()

class Tests(unittest.TestCase):
    def test_exact(self):
        r=report([source(rows=[row('a.py'),row('b.py')])]); self.assertEqual((r['exact_groups'],r['review_groups'],r['deletions']),(1,1,0))
    def test_distinct(self):
        self.assertEqual(report([source(rows=[row('a.py'),row('b.py',B)])])['exact_groups'],0)
    def test_cross_repo(self):
        r=report([source('x',[row('a.py')]),source('y',[row('b.py')])]); self.assertEqual(r['groups'][0]['scope'],'cross_repository')
    def test_protected_legacy(self):
        self.assertEqual(report([source(rows=[row('legacy/a.py'),row('a.py')])])['protected_groups'],1)
    def test_protected_repo(self):
        self.assertEqual(report([source('Yolol100/Checklist',[row('a.py')]),source('x',[row('a.py')])])['protected_groups'],1)
    def test_protected_fixture(self):
        self.assertEqual(report([source(rows=[row('tests/fixture.py'),row('a.py')])])['protected_groups'],1)
    def test_protected_backup(self):
        self.assertEqual(report([source(rows=[row('a-backup.py'),row('a.py')])])['protected_groups'],1)
    def test_no_automatic_canonical_selection(self):
        group=report([source(rows=[row('a.py'),row('b.py')])])['groups'][0]
        self.assertNotIn('delete',group); self.assertNotIn('keep',group); self.assertEqual(group['status'],'REVIEW_ONLY')
    def test_mode_mismatch(self):
        self.assertTrue(report([source(rows=[row('a.py'),row('b.py',mode='100755')])])['groups'][0]['mode_mismatch'])
    def test_symlink_skipped(self):
        r=report([source(rows=[row('link.py',mode='120000'),row('a.py')])]); self.assertEqual(r['scripts'],1); self.assertEqual(r['sources'][0]['excluded']['non_regular'],1)
    def test_submodule_skipped(self):
        self.assertEqual(report([source(rows=[row('sub',mode='160000',kind='commit')])])['scripts'],0)
    def test_non_script_skipped(self):
        self.assertEqual(report([source(rows=[row('a.txt')])])['scripts'],0)
    def test_executable_no_suffix(self):
        self.assertEqual(report([source(rows=[row('scripts/run',mode='100755')])])['scripts'],1)
    def test_sensitive_skipped(self):
        r=report([source(rows=[row('config/credentials.py'),row('secrets/foo.js'),row('safe.py')])]); self.assertEqual(r['scripts'],1);self.assertEqual(r['sources'][0]['excluded']['sensitive_name'],2);self.assertNotIn('credentials.py',json.dumps(r))
    def test_name_collision_not_duplicate(self):
        r=report([source(rows=[row('x/a.py'),row('y/a.py',B)])]);self.assertEqual(r['exact_groups'],0);self.assertEqual(r['name_collisions'][0]['status'],'NAME_COLLISION_NOT_DUPLICATE_PROOF')
    def test_truncated_rejected(self):
        with self.assertRaisesRegex(AuditError,'TREE_INCOMPLETE'): report([source(truncated=True)])
    def test_unknown_truncated_rejected(self):
        s=source(); del s['tree']['truncated']
        with self.assertRaises(AuditError): report([s])
    def test_duplicate_path_rejected(self):
        with self.assertRaisesRegex(AuditError,'DUPLICATE_TREE_PATH'): report([source(rows=[row('a.py'),row('a.py',B)])])
    def test_path_traversal_rejected(self):
        for p in ['../a.py','/a.py','a/../b.py','a\\b.py','x\na.py','.git/a.py','x//a.py']:
            with self.subTest(p=p),self.assertRaises(AuditError):report([source(rows=[row(p)])])
    def test_inconsistent_size_rejected(self):
        with self.assertRaisesRegex(AuditError,'INCONSISTENT_BLOB_SIZE'): report([source(rows=[row('a.py'),row('b.py',size=11)])])
    def test_invalid_sha(self):
        with self.assertRaises(AuditError): report([source(rows=[row('a.py','oops')])])
    def test_invalid_size(self):
        for value in [-1,True,'1',None]:
            with self.subTest(value=value),self.assertRaises(AuditError):report([source(rows=[row('a.py',size=value)])])
    def test_invalid_mode(self):
        for mode in ['100666',{},None]:
            with self.subTest(mode=mode),self.assertRaises(AuditError):report([source(rows=[row('a.py',mode=mode)])])
    def test_object_format(self):
        with self.assertRaises(AuditError):report([source(rows=[row('a.py','a'*64)])])
    def test_duplicate_repo_label(self):
        with self.assertRaisesRegex(AuditError,'DUPLICATE_REPOSITORY_LABEL'):report([source('X'),source('x')])
    def test_empty_sources_rejected(self):
        with self.assertRaises(AuditError):report([])
    def test_deterministic_order(self):
        a=[row('z.py'),row('a.py'),row('b.py',B)]
        self.assertEqual(report([source(rows=a)]),report([source(rows=a[::-1])]))
    def test_cli_invalid(self):
        out=io.StringIO(); err=io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):self.assertEqual(main([]),2)
        self.assertEqual(out.getvalue(),''); self.assertIn('BLOCKED',err.getvalue())
    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'manifest.json';p.write_text(json.dumps([source(rows=[row('a.py'),row('b.py')])]))
            with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(main(['--manifest',str(p)]),0);self.assertEqual(main(['--manifest',str(p),'--fail-on-review']),3)
    def test_real_git_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);git(root,'init','-q');git(root,'config','user.name','Synthetic QA');git(root,'config','user.email','qa@example.invalid')
            (root/'a.py').write_text('print(1)\n'); (root/'b.py').write_text('print(1)\n'); (root/'c.py').write_text('print(2)\n')
            git(root,'add','.');git(root,'commit','-qm','fixture'); before=git(root,'status','--porcelain'); commit,tree=local_tree(root)
            self.assertEqual(commit,git(root,'rev-parse','HEAD'));self.assertEqual(tree['sha'],git(root,'rev-parse','HEAD^{tree}'))
            r=report([dict(repo='fixture',commit=commit,tree=tree)])
            self.assertEqual(r['scripts'],3);self.assertEqual(r['exact_groups'],1);self.assertEqual(r['groups'][0]['git_blob_oid'],git(root,'rev-parse','HEAD:a.py'));self.assertEqual(git(root,'status','--porcelain'),before)
            (root/'b.py').write_text('changed\n');(root/'untracked.py').write_text('print(1)\n'); dirty=git(root,'status','--porcelain'); self.assertEqual(local_tree(root),(commit,tree)); self.assertEqual(git(root,'status','--porcelain'),dirty)
    def test_wrong_git_root(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);git(root,'init','-q');(root/'sub').mkdir()
            with self.assertRaisesRegex(AuditError,'REPO_ROOT_MISMATCH'):local_tree(root/'sub')
    def test_git_ref_option_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(AuditError,'INVALID_REF'):local_tree(d,'--help')

if __name__=='__main__':unittest.main(verbosity=2)
