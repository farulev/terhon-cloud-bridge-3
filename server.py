"""Authenticated diagnostic bridge. Never executes arbitrary remote commands."""
import hashlib, hmac, json, os, re, secrets, sqlite3, time
from contextlib import contextmanager

OPS = {'ping', 'local_time', 'system_info', 'disk_free'}
MAX_BODY = 16384
ID = re.compile(r'^[A-Za-z0-9_-]{1,80}$')
SCHEMA = [
    'CREATE TABLE IF NOT EXISTS pairing (digest TEXT PRIMARY KEY, device TEXT NOT NULL, expires BIGINT NOT NULL, used INTEGER NOT NULL DEFAULT 0)',
    'CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE, heartbeat BIGINT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, device TEXT NOT NULL, op TEXT NOT NULL, status TEXT NOT NULL, created BIGINT NOT NULL, lease BIGINT NOT NULL DEFAULT 0, result TEXT)',
    'CREATE INDEX IF NOT EXISTS jobs_queue ON jobs(device,status,created)',
]

def digest(x): return hashlib.sha256(x.encode()).hexdigest()
class Problem(Exception):
    def __init__(self, status, message): self.status, self.message = status, message

class Store:
    def __init__(self, url='', local=''):
        self.url, self.local = url, local
        if not (url or local): raise RuntimeError('DATABASE_URL is required')
        with self.tx() as c:
            for sql in SCHEMA: c.execute(sql)
    @contextmanager
    def tx(self):
        if self.url:
            import psycopg
            from psycopg.rows import dict_row
            conn=psycopg.connect(self.url, row_factory=dict_row, connect_timeout=8)
        else:
            conn=sqlite3.connect(self.local, timeout=10); conn.row_factory=sqlite3.Row
        try:
            if not self.url: conn.execute('BEGIN IMMEDIATE')
            yield Session(conn, bool(self.url))
            conn.commit()
        except BaseException:
            conn.rollback(); raise
        finally: conn.close()

class Session:
    def __init__(self,conn,pg): self.conn,self.pg=conn,pg
    def execute(self,sql,args=()): return self.conn.execute(sql.replace('?', '%s') if self.pg else sql,args)
    def one(self,sql,args=()): return self.execute(sql,args).fetchone()

class Bridge:
    def __init__(self, store, owner):
        if len(owner)<32: raise RuntimeError('OWNER_TOKEN must be at least 32 characters')
        self.store,self.owner=store,owner
    def dispatch(self,method,path,auth,b):
        now=int(time.time())
        if method=='GET' and path=='/healthz':
            with self.store.tx() as c: c.one('SELECT 1')
            return {'ok':True,'version':'3.0-diagnostic-preview'}
        if method!='POST': raise Problem(405,'method not allowed')
        with self.store.tx() as c:
            if path.startswith('/v1/owner/'):
                if not hmac.compare_digest(auth, self.owner): raise Problem(401,'unauthorized')
                device=b.get('device','windows-terhon')
                if not isinstance(device,str) or not ID.fullmatch(device): raise Problem(400,'invalid device')
                if path=='/v1/owner/pair':
                    # Any previous unused code for this device is invalidated.
                    c.execute('UPDATE pairing SET used=1 WHERE device=? AND used=0',(device,))
                    c.execute('DELETE FROM pairing WHERE expires<?',(now,))
                    code=secrets.token_urlsafe(24)
                    c.execute('INSERT INTO pairing(digest,device,expires) VALUES(?,?,?)',(digest(code),device,now+600))
                    return {'code':code,'expires_in':600}
                if path=='/v1/owner/revoke':
                    c.execute('DELETE FROM devices WHERE id=?',(device,))
                    c.execute('UPDATE pairing SET used=1 WHERE device=?',(device,))
                    return {'revoked':True}
                if path=='/v1/owner/device':
                    d=c.one('SELECT heartbeat FROM devices WHERE id=?',(device,))
                    return {'enrolled':bool(d),'heartbeat':d['heartbeat'] if d else None,'online':bool(d and now-d['heartbeat']<=120)}
                if path=='/v1/owner/submit':
                    j,op=b.get('id'),b.get('op')
                    if not isinstance(j,str) or not ID.fullmatch(j) or op not in OPS: raise Problem(400,'invalid job or operation')
                    if not c.one('SELECT id FROM devices WHERE id=?',(device,)): raise Problem(409,'device not enrolled')
                    c.execute("INSERT INTO jobs(id,device,op,status,created) VALUES(?,?,?,'queued',?) ON CONFLICT(id) DO NOTHING",(j,device,op,now))
                    row=c.one('SELECT device,op,status FROM jobs WHERE id=?',(j,))
                    if row['device']!=device or row['op']!=op: raise Problem(409,'job id already used')
                    return {'id':j,'status':row['status']}
                if path=='/v1/owner/job':
                    j=b.get('id')
                    if not isinstance(j,str) or not ID.fullmatch(j): raise Problem(400,'invalid job')
                    r=c.one('SELECT id,device,op,status,result FROM jobs WHERE id=? AND device=?',(j,device))
                    if not r: raise Problem(404,'unknown job')
                    out=dict(r);out['result']=json.loads(out['result']) if out['result'] else None
                    return out
                raise Problem(404,'unknown route')
            if path=='/v1/enroll':
                code=b.get('code')
                if not isinstance(code,str) or not 30<=len(code)<=100: raise Problem(401,'invalid enrollment')
                d=digest(code)
                row=c.one('SELECT device FROM pairing WHERE digest=? AND used=0 AND expires>=?',(d,now))
                if not row or c.execute('UPDATE pairing SET used=1 WHERE digest=? AND used=0 AND expires>=?',(d,now)).rowcount!=1: raise Problem(401,'invalid enrollment')
                token=secrets.token_urlsafe(32); device=row['device']
                c.execute('INSERT INTO devices(id,digest,heartbeat) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET digest=excluded.digest,heartbeat=excluded.heartbeat',(device,digest(token),now))
                return {'device':device,'token':token}
            if not path.startswith('/v1/agent/'): raise Problem(404,'unknown route')
            if not 30<=len(auth)<=100: raise Problem(401,'unauthorized')
            d=c.one('SELECT id FROM devices WHERE digest=?',(digest(auth),))
            if not d: raise Problem(401,'unauthorized')
            device=d['id'];c.execute('UPDATE devices SET heartbeat=? WHERE id=?',(now,device))
            if path=='/v1/agent/poll':
                query="SELECT id,op FROM jobs WHERE device=? AND (status='queued' OR (status='leased' AND lease<=?)) ORDER BY created,id LIMIT 1"
                if c.pg: query+=' FOR UPDATE SKIP LOCKED'
                row=c.one(query,(device,now))
                if not row: return {'job':None}
                c.execute("UPDATE jobs SET status='leased',lease=? WHERE id=?",(now+90,row['id']))
                return {'job':dict(row)}
            if path=='/v1/agent/result':
                j,result=b.get('id'),b.get('result')
                if not isinstance(j,str) or not ID.fullmatch(j) or not isinstance(result,dict): raise Problem(400,'invalid result')
                data=json.dumps(result,sort_keys=True,ensure_ascii=True)
                if len(data)>8192: raise Problem(400,'result too large')
                r=c.one('SELECT status,result FROM jobs WHERE id=? AND device=?',(j,device))
                if not r: raise Problem(404,'unknown job')
                if r['status']=='completed':
                    if r['result']!=data: raise Problem(409,'different result already saved')
                    return {'saved':True}
                if r['status']!='leased': raise Problem(409,'not leased')
                cur=c.execute("UPDATE jobs SET status='completed',result=? WHERE id=? AND device=? AND status='leased'",(data,j,device))
                if cur.rowcount!=1: raise Problem(409,'result race; retry')
                return {'saved':True}
            raise Problem(404,'unknown route')
    def __call__(self,environ,start_response):
        try:
            method=environ.get('REQUEST_METHOD','GET');path=environ.get('PATH_INFO','')
            token=environ.get('HTTP_AUTHORIZATION','')
            auth=token[7:] if token.startswith('Bearer ') else ''
            if method=='POST':
                if environ.get('CONTENT_TYPE','').split(';')[0]!='application/json': raise Problem(415,'JSON required')
                try: n=int(environ.get('CONTENT_LENGTH') or 0)
                except ValueError: raise Problem(400,'invalid content length')
                if not 0<n<=MAX_BODY: raise Problem(413,'invalid body size')
                try: b=json.loads(environ['wsgi.input'].read(n))
                except (ValueError,UnicodeError): raise Problem(400,'invalid JSON')
                if not isinstance(b,dict): raise Problem(400,'JSON object required')
            else: b={}
            data=self.dispatch(method,path,auth,b);status=200
        except Problem as e: status,data=e.status,{'error':e.message}
        except Exception: status,data=503,{'error':'service temporarily unavailable'}
        raw=json.dumps(data,ensure_ascii=True).encode()
        from http import HTTPStatus
        start_response(f'{status} {HTTPStatus(status).phrase}', [('Content-Type','application/json'),('Cache-Control','no-store'),('Content-Length',str(len(raw)))])
        return [raw]

def create_app():
    url=os.environ.get('DATABASE_URL',''); local=os.environ.get('LOCAL_TEST_DB','')
    return Bridge(Store(url,local),os.environ['OWNER_TOKEN'])
