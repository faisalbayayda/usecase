import unittest, tempfile, subprocess, sys, os
class AppTests(unittest.TestCase):
    def test_streamlit_workflow(self):
        with tempfile.TemporaryDirectory() as d:
            code="""
from streamlit.testing.v1 import AppTest
a=AppTest.from_file('app.py',default_timeout=20).run()
assert not a.exception, a.exception
next(b for b in a.button if b.label=='Generate plan').click().run()
assert not a.exception, a.exception
assert any('streamstats' in c.value for c in a.code)
next(b for b in a.button if b.label=='Save use case locally').click().run()
assert not a.exception, a.exception
a.sidebar.radio[0].set_value('Troubleshooting').run()
assert not a.exception, a.exception
a.radio(key='status_0').set_value('No results or missing fields').run()
assert next(b for b in a.button if b.label=='Record result and continue').disabled
a.radio(key='status_0').set_value('Expected results / verified').run()
next(b for b in a.button if b.label=='Record result and continue').click().run()
assert not a.exception, a.exception
assert any(h.value=='Verify event types' for h in a.subheader)
a.sidebar.radio[0].set_value('Use case library').run()
assert not a.exception, a.exception
assert len(a.selectbox)>0
a.sidebar.radio[0].set_value('Customer profiles').run()
assert not a.exception, a.exception
"""
            p=subprocess.run([sys.executable,"-c",code],env={**os.environ,"SIEM_DATA_DIR":d},capture_output=True,text=True,timeout=60)
            self.assertEqual(p.returncode,0,p.stdout+p.stderr)
