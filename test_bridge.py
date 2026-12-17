import tempfile, pathlib, unittest, time, io, json
from server import Store,Bridge,Problem,digest
from agent import ledger,save
class TestBridge(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.p=pathlib.Path(self.tmp.name);self.owner='test-owner-token-'+'x'*32;self.app=Bridge(Store(local=str(self.p/'cloud.db')),self.owner)
 def tearDown(self): self.tmp.cleanup()
 def call(self,path,b={},auth=None):return self.app.dispatch('POST',path,self.owner if auth is None else auth,b)
 def enroll(self,d='pc'):
  p=self.call('/v1/owner/pair',{'device':d});return self.call('/v1/enroll',{'code':p['code']},'')['token']
 def test_roundtrip(self):
  t=self.enroll();self.call('/v1/owner/submit',{'device':'pc','op':'ping','id':'j1'});j=self.call('/v1/agent/poll',{},t)['job'];self.assertEqual(j['id'],'j1');self.assertIsNone(self.call('/v1/agent/poll',{},t)['job']);c=ledger(self.p/'local.db');res=save(c,j);c.close();c=ledger(self.p/'local.db');self.assertEqual(save(c,j),res);c.close();self.assertTrue(self.call('/v1/agent/result',{'id':'j1','result':res},t)['saved']);self.assertTrue(self.call('/v1/agent/result',{'id':'j1','result':res},t)['saved']);self.assertEqual(self.call('/v1/owner/job',{'device':'pc','id':'j1'})['result'],{'pong':True})
 def test_auth_and_pair_replay(self):
  with self.assertRaises(Problem):self.call('/v1/owner/pair',{},'wrong')
  code=self.call('/v1/owner/pair',{'device':'pc'})['code'];self.call('/v1/enroll',{'code':code},'')
  with self.assertRaises(Problem):self.call('/v1/enroll',{'code':code},'')
 def test_expired_pair(self):
  code=self.call('/v1/owner/pair',{'device':'pc'})['code']
  with self.app.store.tx() as c:c.execute('UPDATE pairing SET expires=? WHERE digest=?',(int(time.time())-1,digest(code)))
  with self.assertRaises(Problem):self.call('/v1/enroll',{'code':code},'')
 def test_isolation_and_allowlist(self):
  a=self.enroll('a');b=self.enroll('b')
  with self.assertRaises(Problem):self.call('/v1/owner/submit',{'device':'a','op':'shell','id':'x'})
  self.call('/v1/owner/submit',{'device':'a','op':'ping','id':'x'})
  self.call('/v1/agent/poll',{},a)
  with self.assertRaises(Problem):self.call('/v1/agent/result',{'id':'x','result':{}},b)
  self.assertIsNone(self.call('/v1/agent/poll',{},b)['job'])
 def test_lease_and_revoke(self):
  t=self.enroll();self.call('/v1/owner/submit',{'device':'pc','op':'ping','id':'j'});self.call('/v1/agent/poll',{},t)
  with self.app.store.tx() as c:c.execute('UPDATE jobs SET lease=0 WHERE id=?',('j',))
  self.assertEqual(self.call('/v1/agent/poll',{},t)['job']['id'],'j');self.call('/v1/owner/revoke',{'device':'pc'})
  with self.assertRaises(Problem):self.call('/v1/agent/poll',{},t)
 def test_idempotency(self):
  self.enroll();b={'device':'pc','op':'ping','id':'same'};self.assertEqual(self.call('/v1/owner/submit',b),self.call('/v1/owner/submit',b))
  with self.assertRaises(Problem):self.call('/v1/owner/submit',{**b,'op':'local_time'})
 def test_wsgi(self):
  stat=[];raw=b''.join(self.app({'REQUEST_METHOD':'GET','PATH_INFO':'/healthz'},lambda s,h:stat.append(s)));self.assertEqual(stat,['200 OK']);self.assertTrue(json.loads(raw)['ok'])
  data=b'{}';stat=[];raw=b''.join(self.app({'REQUEST_METHOD':'POST','PATH_INFO':'/v1/owner/pair','CONTENT_TYPE':'application/json','CONTENT_LENGTH':str(len(data)),'wsgi.input':io.BytesIO(data)},lambda s,h:stat.append(s)));self.assertEqual(stat,['401 Unauthorized'])
if __name__=='__main__':unittest.main()
