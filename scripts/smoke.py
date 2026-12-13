"""Run on a disposable RustMon instance."""
import json,os,time,urllib.request as u,urllib.error,uuid
url=os.getenv('URL','http://127.0.0.1:8080')
admin=os.environ['ADMIN_TOKEN']
agent=os.environ['AGENT_TOKEN']
def api(path,key=admin,payload=None,expect=200):
    req=u.Request(url+'/api/'+path,data=json.dumps(payload).encode() if payload is not None else None,headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'})
    try:
        with u.urlopen(req,timeout=10) as response:
            code=response.status
            body=response.read()
    except urllib.error.HTTPError as e:
        code=e.code
        body=e.read()
    assert code==expect,(path,code,body)
    return json.loads(body) if body else None
for _ in range(40):
    try:
        if api('dashboard?q=collector')['matches']>=3:break
    except (OSError,AssertionError):pass
    time.sleep(1)
else:raise RuntimeError('no collector report')
api('dashboard',agent,expect=401)
host='test-'+uuid.uuid4().hex
report=dict(site='ci',host=host,cpu=96,memory=81,disk=21)
api('ingest',admin,report,401)
api('ingest',agent,dict(report,cpu=-1),400)
api('ingest',agent,report,204)
page=api('dashboard?site=ci&q='+host)
assert [r['state'] for r in page['rows']]==['CRIT','WARN','OK']
check=page['rows'][0]
path='checks/'+str(check['id'])
ack=dict(note='investigating',changed=check['changed'])
api(path+'/ack',admin,ack,204)
api('ingest',agent,report,204)
assert api(path)['check']['ack']==ack['note']
api('ingest',agent,dict(report,cpu=10),204)
api(path+'/ack',admin,ack,409)
detail=api(path)
assert detail['check']['ack']=='' and detail['check']['state']=='OK'
assert len(detail['history'])==3 and len(detail['events'])==3
print('PASS collector, authorization, validation, states, filters, acknowledgement, recovery, history')
