import unittest, tempfile
from pathlib import Path
from dataclasses import replace
from engine import *
from ai import ask, payload_for_ai
import storage

def sample():
    fields=fields_from_text("_time,user,src_ip,EventCode,host,index,sourcetype")
    return Case("Failed logins followed by success","Windows AD","windows","XmlWinEventLog:Security",fields,list(TEMPLATES)[0],suggest_mapping(fields),customer="test_alias")
class EngineTests(unittest.TestCase):
    def test_draft(self):
        p=generate(sample()); self.assertFalse(p["missing"])
        self.assertIn("current=f time_window=10m",p["query"])
        self.assertIn("uc_episode",p["query"]); self.assertIn("last_failure<_time",p["query"])
        self.assertNotIn("info_max_time",p["query"]); self.assertIn("info_max_time-300",p["scheduled_query"])
    def test_missing(self):
        c=sample(); c.fields.remove("src_ip")
        p=generate(c); self.assertIn("src",p["missing"]); self.assertEqual(p["query"],"")
    def test_custom(self):
        self.assertFalse(generate(replace(sample(),template="Other / custom"))["query"])
    def test_templates(self):
        for t in list(TEMPLATES)[:-1]: self.assertTrue(generate(replace(sample(),template=t))["query"])
    def test_injection(self):
        with self.assertRaises(ValueError): generate(replace(sample(),index='foo | delete'))
        self.assertEqual(spl_literal('a"b'),'"a\\"b"')
    def test_troubleshoot(self):
        p=generate(sample())
        self.assertEqual(len({troubleshooting(p,i)[0] for i in range(6)}),6)
    def test_ai_consent(self):
        c=sample(); p=generate(c)
        self.assertNotIn("test_alias",payload_for_ai(p["case"],p))
        with self.assertRaises(ValueError): ask("OpenAI","any",p["case"],p)
    def test_reference(self):
        fails=[(i,"a","ip","4625") for i in range(5)]
        self.assertEqual(len(simulate_sequence(fails+[(10,"a","ip","4624")])),1)
        for extra in [(10,"b","ip","4624"),(10,"a","other","4624"),(900,"a","ip","4624"),(4,"a","ip","4624")]:
            self.assertEqual(simulate_sequence(fails+[extra]),[])
        self.assertEqual(simulate_sequence(fails[:4]+[(10,"a","ip","4624")]),[])
        self.assertEqual(simulate_sequence(fails+[(10,"a","ip","4624"),(11,"a","ip","4624")]),[(10,"a","ip")])
        self.assertEqual(len(simulate_sequence(fails+[(10,"a","ip","4624")]+[(20+i,"a","ip","4625") for i in range(5)]+[(30,"a","ip","4624")])),2)
    def test_storage(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"test.sqlite3"
            storage.save_profile("demo",{"index":"windows"},db); self.assertEqual(storage.profiles(db)["demo"]["index"],"windows")
            storage.save_case("demo",generate(sample()),db); entries=storage.cases(db); self.assertEqual(len(entries),1)
            storage.delete_case(entries[0][0],db); self.assertFalse(storage.cases(db))
            storage.delete_profile("demo",db); self.assertFalse(storage.profiles(db))

if __name__=="__main__": unittest.main()
