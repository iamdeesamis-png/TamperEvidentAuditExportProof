import unittest
from auditproof.core import append,verify,export_bundle,verify_export,ZERO
class AuditTests(unittest.TestCase):
 def sample(self):
  r=[]; append(r,{"event":"created","actor":"SYN-A"}); append(r,{"event":"updated","password":"synthetic-secret"}); return r
 def test_valid_chain(self):
  r=self.sample(); self.assertTrue(verify(r,2,r[-1]["hash"])["valid"])
 def test_tamper(self):
  r=self.sample(); r[0]["payload"]["event"]="altered"
  with self.assertRaises(ValueError): verify(r,2,r[-1]["hash"])
 def test_reorder(self):
  r=self.sample(); r.reverse()
  with self.assertRaises(ValueError): verify(r,2,r[-1]["hash"])
 def test_truncation(self):
  r=self.sample()
  with self.assertRaises(ValueError): verify(r[:1],2,r[-1]["hash"])
 def test_head_mismatch(self):
  r=self.sample()
  with self.assertRaises(ValueError): verify(r,2,"f"*64)
 def test_sequence_gap(self):
  r=self.sample(); r[1]["seq"]=4
  with self.assertRaises(ValueError): verify(r,2,r[-1]["hash"])
 def test_previous_hash_mismatch(self):
  r=self.sample(); r[1]["prev"]="f"*64
  with self.assertRaises(ValueError): verify(r,2,r[-1]["hash"])
 def test_export_valid(self): self.assertTrue(verify_export(export_bundle(self.sample()))["valid"])
 def test_redaction(self):
  b=export_bundle(self.sample()); self.assertEqual(b["records"][1]["payload"]["password"],"[REDACTED]")
 def test_export_tamper(self):
  b=export_bundle(self.sample()); b["records"][0]["payload"]["event"]="x"
  with self.assertRaises(ValueError): verify_export(b)
 def test_export_truncated(self):
  b=export_bundle(self.sample()); b["records"].pop()
  with self.assertRaises(ValueError): verify_export(b)
 def test_unsigned_disclosed(self): self.assertEqual(export_bundle(self.sample())["authenticity"],"UNSIGNED_LOCAL_HASH_ONLY")
if __name__=="__main__": unittest.main()
