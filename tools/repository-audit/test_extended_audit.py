import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from duplicate_audit import AuditError, local_tree
from extended_audit import (metadata, baseline_delta, extract, functions_compare, package_versions,
                            version_drift, deep_scan, main, unique_json, pinned_blob, category)
from test_duplicate_audit import row, source, git, A, B

BODY = '''def process(items, factor):
    total = 0
    for item in items:
        if item > 0:
            total += item * factor
        else:
            total -= item
    if total > 100:
        total = total // 2
    return total
'''

class ExtendedTests(unittest.TestCase):
    def audit(self,rows,repo='testrepo',protect=('Checklist',)):
        return metadata([source(repo,rows)],protect)
    def test_workflows(self):
        a=self.audit([row('.github/workflows/a.yml'),row('.github/workflows/b.yaml')]);self.assertEqual(a['metadata_counts'],{'workflow':2});self.assertEqual(a['metadata_groups'][0]['category'],'workflow')
    def test_config(self):
        a=self.audit([row('a/package.json'),row('b/package.json')]);self.assertEqual(a['metadata_groups'][0]['category'],'dependency_config')
    def test_categories_do_not_mix(self):
        self.assertEqual(self.audit([row('package.json'),row('.github/workflows/a.yml'),row('x.py')])['metadata_groups'],[])
    def test_protected_workflow(self):
        a=self.audit([row('legacy/package.json'),row('package.json')]);self.assertEqual(a['metadata_groups'][0]['status'],'PRESERVE_PROTECTED')
    def test_invalid_config_size(self):
        with self.assertRaises(AuditError):self.audit([row('package.json',size=-1)])
    def test_sensitive_config(self):
        self.assertEqual(self.audit([row('secrets/package.json')])['metadata_counts'],{})
    def test_bad_tree(self):
        with self.assertRaises(AuditError):metadata([source(truncated=True)],[])
    def test_unchanged_baseline(self):
        a=self.audit([row('a.py'),row('b.py')]);self.assertEqual(baseline_delta(a,a)['active_review_groups'],0)
    def test_new_group(self):
        a=self.audit([row('a.py')]);b=self.audit([row('a.py'),row('b.py')]);self.assertEqual(baseline_delta(a,b)['active_review_groups'],1)
    def test_add_to_protected_group(self):
        a=self.audit([row('legacy/a.py'),row('legacy/b.py')]);b=self.audit([row('legacy/a.py'),row('legacy/b.py'),row('active.py')]);d=baseline_delta(a,b);self.assertEqual(d['active_review_groups'],1);self.assertEqual(len(d['new_groups_or_members'][0]['members']),1)
    def test_new_protected_member(self):
        a=self.audit([row('a.py'),row('b.py')]);b=self.audit([row('a.py'),row('b.py'),row('legacy/c.py')]);self.assertEqual(baseline_delta(a,b)['active_review_groups'],0)
    def test_removed_group(self):
        a=self.audit([row('a.py'),row('b.py')]);b=self.audit([row('a.py')]);self.assertEqual(baseline_delta(a,b)['removed_group_members'],2)
    def test_different_scope(self):
        with self.assertRaisesRegex(AuditError,'BASELINE_SCOPE_MISMATCH'):baseline_delta(self.audit([],repo='a'),self.audit([],repo='b'))
    def test_different_policy(self):
        with self.assertRaisesRegex(AuditError,'BASELINE_POLICY_MISMATCH'):baseline_delta(self.audit([]),self.audit([],protect=()))
    def functions(self,text,path='a.py',protected=False):
        fs,limited=extract('testrepo',path,text.encode(),protected);self.assertFalse(limited);return fs
    def test_ast_exact(self):
        a=self.functions(BODY);b=self.functions('# comment\n'+BODY,'b.py');r=functions_compare(a+b);self.assertEqual(r['findings'][0]['kind'],'PYTHON_AST_EXACT');self.assertEqual(r['findings'][0]['members'][1]['start_line'],2)
    def test_relaxed(self):
        a=self.functions(BODY);b=self.functions(BODY.replace('process','work').replace('total','result').replace('100','200'),'b.py');self.assertEqual(functions_compare(a+b)['findings'][0]['kind'],'PYTHON_RELAXED_TOKENS')
    def test_near_miss(self):
        a=self.functions(BODY);b=self.functions(BODY.replace("if total > 100:","if total > 100 and factor > 1:"),"b.py");self.assertEqual(functions_compare(a+b)["findings"][0]["kind"],"PYTHON_NEAR_MISS_HEURISTIC")
    def test_unrelated_functions(self):
        a=self.functions(BODY);b=self.functions('def get(p):\n    value = p.get("name", "")\n    if not value:\n        raise ValueError("required")\n    result = value.strip().lower().split(" " )\n    return {"name": result, "valid": True}\n', 'b.py');self.assertEqual(functions_compare(a+b)['findings'],[])
    def test_same_file_non_overlapping(self):
        a=self.functions(BODY+'\n'+BODY);self.assertEqual(len(functions_compare(a)['findings']),1)
    def test_same_function_no_self_match(self):
        a=self.functions(BODY);self.assertEqual(functions_compare(a+a)['findings'],[])
    def test_protected_clone(self):
        a=self.functions(BODY);b=self.functions(BODY,'b.py',True);self.assertEqual(functions_compare(a+b)['findings'][0]['status'],'PRESERVE_PROTECTED')
    def test_tiny_function(self):
        self.assertEqual(self.functions('def f():\n    return 1\n'),[])
    def test_parse_failure(self):
        with self.assertRaises(SyntaxError):extract('r','a.py',b'def ?')
    def test_limits(self):
        a=self.functions(BODY);b=self.functions(BODY,'b.py');self.assertTrue(functions_compare(a+b,pair_limit=0)['limited']);self.assertTrue(extract('r','a.py',BODY.encode(),limit=0)[1])
    def test_dependency_drift(self):
        a=package_versions('r','package.json',b'{"dependencies":{"lib":"^1"}}');b=package_versions('s','package.json',b'{"dependencies":{"lib":"^2"}}');r=version_drift(a+b);self.assertEqual(len(r),1);self.assertNotIn('^1',json.dumps(r));self.assertNotIn('"lib"',json.dumps(r))
    def test_same_version(self):
        a=package_versions('r','package.json',b'{"dependencies":{"lib":"1"}}');self.assertEqual(version_drift(a+a),[])
    def test_composer_is_separate(self):
        a=package_versions('r','package.json',b'{"dependencies":{"lib":"1"}}');b=package_versions('r','composer.json',b'{"require":{"lib":"2"}}');self.assertEqual(version_drift(a+b),[])
    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(AuditError,'DUPLICATE_JSON_KEY'):unique_json(b'{"a":1,"a":2}')
    def test_missing_local_root(self):
        self.assertEqual(deep_scan([source(rows=[row('a.py')])],{},[])['status'],'PARTIAL')
    def test_real_pinned_deep(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);git(p,'init','-q');git(p,'config','user.name','QA');git(p,'config','user.email','qa@example.invalid')
            (p/'a.py').write_text(BODY);(p/'b.py').write_text(BODY.replace('total','result'));(p/'package.json').write_text('{"dependencies":{"lib":"1"}}');git(p,'add','.');git(p,'commit','-qm','base');c,t=local_tree(p)
            (p/'a.py').write_text('BROKEN');(p/'untracked.py').write_text(BODY);before=git(p,'status','--porcelain');a=deep_scan([{'repo':'r','commit':c,'tree':t}],{'r':p},[])
            self.assertEqual(a['status'],'COMPLETE_WITHIN_DECLARED_SCOPE');self.assertEqual(a['files_read'],3);self.assertEqual(len(a['function_clones']['findings']),1);self.assertEqual(git(p,'status','--porcelain'),before)
            bad=next(r for r in t['tree'] if r['path']=='a.py').copy();bad['size']+=1
            with self.assertRaises(AuditError):pinned_blob(p,bad)
    def test_cli_baseline_and_partial(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a.json';b=Path(d)/'b.json';a.write_text(json.dumps([source(rows=[row('a.py')])]));b.write_text(json.dumps([source(rows=[row('a.py'),row('b.py')])]))
            with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(['--manifest',str(b),'--base-manifest',str(a),'--fail-on-new']),3)
                self.assertEqual(main(['--manifest',str(b),'--deep']),2)
                self.assertEqual(main(['--manifest',str(b),'--fail-on-new']),2)
                self.assertEqual(main(['--manifest',str(b)]),0)
    def test_category_only_workflow_yaml(self):
        self.assertIsNone(category('foo/workflows/a.yml'));self.assertIsNone(category('.github/workflows/a.py'))

if __name__=='__main__':unittest.main()
