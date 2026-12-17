"""Local owner CLI; token can be stored with Windows DPAPI, never in the repo."""
import argparse, getpass, json, os, uuid
from agent import api, dpapi, ROOT
p=argparse.ArgumentParser();p.add_argument('url');p.add_argument('action',choices=['configure','pair','device','submit','job','revoke']);p.add_argument('--device',default='windows-terhon');p.add_argument('--op',choices=['ping','local_time','system_info','disk_free']);p.add_argument('--id');a=p.parse_args()
ROOT.mkdir(parents=True,exist_ok=True)
store=ROOT/'owner.dpapi'
if a.action=='configure':
    token=getpass.getpass('Owner token (from Render Environment): ').strip()
    if len(token)<32: p.error('Owner token is too short')
    api(a.url,'/v1/owner/device',{'device':a.device},token)
    tmp=ROOT/'owner.tmp';tmp.write_bytes(dpapi(json.dumps({'url':a.url.rstrip('/'),'token':token}).encode(),True));os.replace(tmp,store)
    print('Owner credentials verified and stored with Windows DPAPI');raise SystemExit(0)
if os.name=='nt' and store.exists():
    cfg=json.loads(dpapi(store.read_bytes(),False))
    if cfg['url']!=a.url.rstrip('/'):p.error('URL changed; configure credentials again')
    token=cfg['token']
else: token=getpass.getpass('Owner token (from Render Environment): ')
b={'device':a.device}
if a.action=='submit':
    if not a.op: p.error('--op required')
    b.update(op=a.op,id=a.id or uuid.uuid4().hex)
if a.action=='job':
    if not a.id:p.error('--id required')
    b['id']=a.id
print(json.dumps(api(a.url,'/v1/owner/'+a.action,b,token),indent=2))
