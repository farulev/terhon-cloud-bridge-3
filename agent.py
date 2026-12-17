"""Windows agent with DPAPI credentials and a durable read-only job ledger."""
import argparse, ctypes, datetime, getpass, json, os, pathlib, platform, random, re, shutil, sqlite3, sys, time, urllib.request, urllib.error, urllib.parse
ROOT=pathlib.Path(os.environ.get('LOCALAPPDATA',str(pathlib.Path.home())))/'TerhonCloudBridge3'
ID=re.compile(r'^[A-Za-z0-9_-]{1,80}$')
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None

def api(base,path,body,token=''):
    u=urllib.parse.urlsplit(base)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.path not in ('','/') or u.query or u.fragment: raise ValueError('HTTPS origin required')
    headers={'Content-Type':'application/json'}
    if token: headers['Authorization']='Bearer '+token
    req=urllib.request.Request(base.rstrip('/')+path,data=json.dumps(body).encode(),headers=headers,method='POST')
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=25) as r:
        raw=r.read(65537)
        if len(raw)>65536: raise ValueError('response too large')
        return json.loads(raw)

def dpapi(data,protect):
    if os.name!='nt': raise RuntimeError('Windows DPAPI required')
    from ctypes import wintypes
    class Blob(ctypes.Structure): _fields_=[('cbData',wintypes.DWORD),('pbData',ctypes.POINTER(ctypes.c_ubyte))]
    buf=ctypes.create_string_buffer(data); inp=Blob(len(data),ctypes.cast(buf,ctypes.POINTER(ctypes.c_ubyte))); out=Blob()
    crypt=ctypes.WinDLL('crypt32',use_last_error=True); kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    fn=crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    fn.argtypes=[ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(Blob)]
    fn.restype=wintypes.BOOL; kernel.LocalFree.argtypes=[ctypes.c_void_p];kernel.LocalFree.restype=ctypes.c_void_p
    if not fn(ctypes.byref(inp),None,None,None,None,1,ctypes.byref(out)): raise ctypes.WinError(ctypes.get_last_error())
    try: return ctypes.string_at(out.pbData,out.cbData)
    finally: kernel.LocalFree(out.pbData)

def perform(op):
    if op=='ping': return {'pong':True}
    if op=='local_time': return {'time':datetime.datetime.now().astimezone().isoformat()}
    if op=='system_info': return {'system':platform.system(),'release':platform.release(),'architecture':platform.machine(),'logical_cpus':os.cpu_count()}
    if op=='disk_free':
        d=shutil.disk_usage(ROOT); return {'total_bytes':d.total,'free_bytes':d.free}
    return {'error':'operation not allowed'}

def ledger(path):
    c=sqlite3.connect(path,timeout=10);c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA synchronous=FULL')
    c.execute('CREATE TABLE IF NOT EXISTS results(id TEXT PRIMARY KEY, op TEXT NOT NULL, result TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0)');c.commit();return c

def save(c,job):
    j,op=job['id'],job['op']
    if not isinstance(j,str) or not ID.fullmatch(j) or not isinstance(op,str): raise ValueError('invalid job')
    old=c.execute('SELECT op,result FROM results WHERE id=?',(j,)).fetchone()
    if old:
        if old[0]!=op: raise ValueError('job id reused')
        return json.loads(old[1])
    result=perform(op);c.execute('INSERT INTO results(id,op,result) VALUES(?,?,?)',(j,op,json.dumps(result,sort_keys=True)));c.commit();return result

def run():
    import msvcrt
    with (ROOT/'worker.lock').open('a+b') as lock:
        lock.seek(0,2)
        if not lock.tell(): lock.write(b'0');lock.flush()
        lock.seek(0)
        try: msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        except OSError: return
        cfg=json.loads(dpapi((ROOT/'credentials.dpapi').read_bytes(),False))
        c=ledger(ROOT/'jobs.sqlite3');delay=5
        while True:
            try:
                # Deliver previously persisted results first. Unknown jobs are retained for manual recovery.
                for j,result in c.execute('SELECT id,result FROM results WHERE delivered=0').fetchall():
                    try: api(cfg['url'],'/v1/agent/result',{'id':j,'result':json.loads(result)},cfg['token'])
                    except urllib.error.HTTPError as e:
                        if e.code in (404,409): continue
                        raise
                    c.execute('UPDATE results SET delivered=1 WHERE id=?',(j,));c.commit()
                response=api(cfg['url'],'/v1/agent/poll',{},cfg['token'])
                if response.get('job'):
                    job=response['job'];result=save(c,job)
                    api(cfg['url'],'/v1/agent/result',{'id':job['id'],'result':result},cfg['token'])
                    c.execute('UPDATE results SET delivered=1 WHERE id=?',(job['id'],));c.commit()
                delay=5;time.sleep(10+random.random()*3)
            except urllib.error.HTTPError as e:
                delay=max(delay,60) if e.code in (401,403) else delay
                print(f'HTTP {e.code}; reconnecting',flush=True);time.sleep(delay+random.random()*3);delay=min(300,delay*2)
            except (OSError,ValueError,KeyError):
                print('Connection or response error; retrying',flush=True);time.sleep(delay+random.random()*3);delay=min(300,delay*2)

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['enroll','run','status']);p.add_argument('--url');a=p.parse_args();ROOT.mkdir(parents=True,exist_ok=True)
    if a.action=='enroll':
        if not a.url: p.error('--url required')
        code=getpass.getpass('One-time enrollment code: ').strip(); response=api(a.url,'/v1/enroll',{'code':code})
        data=dpapi(json.dumps({'url':a.url,'token':response['token'],'device':response['device']}).encode(),True)
        tmp=ROOT/'credentials.tmp';tmp.write_bytes(data);os.replace(tmp,ROOT/'credentials.dpapi');print('Enrolled; credentials stored using CurrentUser DPAPI')
    elif a.action=='run': run()
    else:
        print('Enrolled:',(ROOT/'credentials.dpapi').exists())
        c=ledger(ROOT/'jobs.sqlite3'); print('Saved results:',c.execute('SELECT COUNT(*) FROM results').fetchone()[0]);print('Pending delivery:',c.execute('SELECT COUNT(*) FROM results WHERE delivered=0').fetchone()[0])
if __name__=='__main__':main()
