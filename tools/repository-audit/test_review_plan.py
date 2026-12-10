from datetime import date
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from duplicate_audit import AuditError
from extended_audit import metadata,group_members
from review_plan import plan,fingerprint,validate_waivers,exact_date,main
from test_duplicate_audit import row,source,A,B

NOW=date(2026,12,2)
class ReviewPlanTests(unittest.TestCase):
    def audit(self,paths): return metadata([source(rows=[row(p) for p in paths])],['Checklist'])
    def waiver(self,audit,expires='2026-12-31'):
        key,m=next(iter(group_members(audit).items()))
        return {'fingerprint':fingerprint(key,m),'ticket':'org/repo#12','expires':expires,'reason':'compatibility'}
    def test_new_active(self):
        a=self.audit(['a.py']);b=self.audit(['a.py','b.py']);r=plan(a,b,[],NOW)
        self.assertEqual(r['queue'][0]['priority'],1);self.assertEqual(r['gate'],'REVIEW_REQUIRED')
    def test_existing_active(self):
        a=self.audit(['a.py','b.py']);r=plan(a,a,[],NOW);self.assertEqual(r['queue'][0]['priority'],2)
    def test_all_protected(self):
        a=self.audit(['legacy/a.py','legacy/b.py']);r=plan(a,a,[],NOW);self.assertEqual(r['queue'][0]['priority'],4)
    def test_mixed_existing(self):
        a=self.audit(['legacy/a.py','b.py']);self.assertEqual(plan(a,a,[],NOW)['queue'][0]['priority'],3)
    def test_waiver_no_override(self):
        a=self.audit(['a.py']);b=self.audit(['a.py','b.py']);r=plan(a,b,[self.waiver(b)],NOW)
        self.assertEqual(r['gate'],'REVIEW_REQUIRED');self.assertEqual(r['queue'][0]['waiver']['status'],'DECLARED_UNVERIFIED');self.assertFalse(r['queue'][0]['automatic_mutation_allowed'])
    def test_expired(self):
        a=self.audit(['a.py','b.py']);r=plan(a,a,[self.waiver(a,'2026-12-01')],NOW);self.assertEqual(r['expired_waivers'],1);self.assertEqual(r['queue'][0]['waiver']['status'],'EXPIRED')
    def test_member_change(self):
        a=self.audit(['a.py','b.py']);b=self.audit(['a.py','b.py','c.py']);w=self.waiver(a);r=plan(a,b,[w],NOW)
        self.assertEqual(r['unused_waivers'],[w['fingerprint']]);self.assertIsNone(r['queue'][0]['waiver'])
    def test_fingerprint_order(self):
        a=self.audit(['a.py','b.py']);b=self.audit(['b.py','a.py']);self.assertEqual(self.waiver(a),self.waiver(b))
    def test_duplicate_waiver(self):
        w=self.waiver(self.audit(['a.py','b.py']));self.assertRaises(AuditError,validate_waivers,[w,w],NOW)
    def test_unknown_reason(self):
        w=self.waiver(self.audit(['a.py','b.py']));w['reason']='anything';self.assertRaises(AuditError,validate_waivers,[w],NOW)
    def test_wrong_ticket(self):
        w=self.waiver(self.audit(['a.py','b.py']));w['ticket']='https://example.com';self.assertRaises(AuditError,validate_waivers,[w],NOW)
    def test_horizon(self):
        w=self.waiver(self.audit(['a.py','b.py']),'2027-12-31');self.assertRaises(AuditError,validate_waivers,[w],NOW)
    def test_date(self):
        for value in ('20261202','2026-02-30','2026-12-02T00:00:00Z',None):
            self.assertRaises(AuditError,exact_date,value)
    def test_cli_gate(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);base=p/'b.json';cur=p/'c.json';base.write_text(json.dumps([source(rows=[row('a.py')])]));cur.write_text(json.dumps([source(rows=[row('a.py'),row('b.py')])]))
            args=['--manifest',str(cur),'--base-manifest',str(base),'--as-of','2026-12-02','--fail-on-new']
            with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()): self.assertEqual(main(args),3)
    def test_no_deletion(self):
        a=self.audit(['a.py','b.py']);r=plan(a,a,[],NOW);self.assertEqual(r['deletions'],0)
        self.assertTrue(all(not q['automatic_mutation_allowed'] for q in r['queue']))
if __name__=='__main__':unittest.main()
