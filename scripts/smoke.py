"""Run on a disposable RustMon instance."""
import io,json,os,time,urllib.request as u,urllib.error,uuid,zipfile
url=os.getenv('URL','http://127.0.0.1:8080')
admin=os.environ['ADMIN_TOKEN']
agent=os.environ['AGENT_TOKEN']
def api(path,key=admin,payload=None,expect=200,headers=None,method=None):
    m=method or ('POST' if payload is not None else 'GET')
    req=u.Request(url+'/api/'+path,data=json.dumps(payload).encode() if payload is not None else None,method=m,headers={'Authorization':'Bearer '+key,'Content-Type':'application/json',**(headers or {})})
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
assert page['role']=='admin'
if os.getenv('VIEWER_TOKEN') and os.getenv('OPERATOR_TOKEN'):
    viewer,operator=os.environ['VIEWER_TOKEN'],os.environ['OPERATOR_TOKEN']
    for key,role in [(viewer,'viewer'),(operator,'operator')]:
        assert api('dashboard',key)['role']==role
        api(path,key)
        api('reports',key)
        api('notifications',key)
        api('hosts',key,dict(site='ci',host=host,alias='Node',mode='push',status='enabled'),403)
        api('ingest',key,report,401)
    api(path+'/ack',viewer,ack,403)
    api(path+'/ack',operator,ack,204)
    print('PASS viewer, operator, admin and ingestion permissions')
else:
    api(path+'/ack',admin,ack,204)
api('ingest',agent,report,204)
assert api(path)['check']['ack']==ack['note']
api('ingest',agent,dict(report,cpu=10),204)
api(path+'/ack',admin,ack,409)
detail=api(path)
assert detail['check']['ack']=='' and detail['check']['state']=='OK'
assert len(detail['history'])==3 and len(detail['events'])==3
print('PASS collector, authorization, validation, states, filters, acknowledgement, recovery, history')

# Stage 2. Keep fixtures separate from the dashboard ACK test.
api('hosts',agent,expect=401)
name='managed-'+uuid.uuid4().hex
cfg=dict(site='lab',host=name,alias='Node',mode='push',status='enabled')
hostrow=api('hosts',admin,cfg)
api('hosts',admin,cfg,409)
hid=hostrow['id']
hp='hosts/'+str(hid)
assert api(hp)['services']==[]
assert api('hosts?site=lab&q='+name)[0]['freshness']=='pending'
report.update(site='lab',host=name,services={'queue':80})
api('ingest',agent,report,204)
def svc():
    return next(x for x in api(hp)['services'] if x['name']=='queue')
def decide(s,action,status=204):
    api(hp+'/services/'+str(s['id']),admin,dict(decision=action,previous=s['decision'],seen=s['seen'],misses=s['misses']),status)
s=svc()
assert s['lifecycle']=='new'
decide(s,'active')
decide(s,'ignored',409)
assert api('dashboard?q='+name)['matches']==4
api('ingest',agent,dict(report,services={}),204)
assert svc()['misses']==1 and svc()['lifecycle']=='active'
api('ingest',agent,dict(report,services=None),204)
assert svc()['misses']==1
api('ingest',agent,dict(report,services={}),204)
assert svc()['lifecycle']=='vanished'
api('ingest',agent,report,204)
assert svc()['id']==s['id'] and svc()['lifecycle']=='active'
decide(svc(),'ignored')
api('ingest',agent,report,204)
assert svc()['lifecycle']=='ignored' and api('dashboard?q='+name)['matches']==3
api('hosts',admin,dict(hostrow,mode='pull'),422)
for status in ['paused','archived','enabled']:
    old=hostrow
    hostrow=api('hosts',admin,dict(old,status=status,alias='Updated'))
    api('hosts',admin,old,409)
    api('ingest',agent,report,204 if status=='enabled' else 409)
    assert api('dashboard?q='+name)['matches']==(3 if status=='enabled' else 0)
print('PASS host CRUD, revisions, pause, archive, restore, accept/ignore and discovery lifecycle')
if os.getenv('TEST_PULL')=='1':
    cfg=dict(site='lab',host='pull-demo',alias='Linux pull',mode='pull',status='enabled')
    pull=api('hosts',admin,cfg)
    hp='hosts/'+str(pull['id'])
    api('ingest',agent,dict(report,host='pull-demo'),409)
    api(hp+'/poll',admin,{},204)
    assert any(s['name']=='CPU.iowait' for s in api(hp)['services'])
    hybrid=api('hosts',admin,dict(pull,mode='hybrid'))
    api('ingest',agent,dict(report,host='pull-demo'),204)
    api(hp+'/poll',admin,{},204)
    api('hosts',admin,dict(hybrid,mode='push'))
    api(hp+'/poll',admin,{},409)
    print('PASS authenticated pull and mode isolation')

# A device may have no CPU reading. Null measurements must not become zeroes.
phone='phone-'+uuid.uuid4().hex
battery=dict(id='Battery',unit='percent',value=98,limits=dict(warn=25,crit=10))
wifi=dict(id='WiFi',unit='dbm',value=-83,limits=dict(warn=-70,crit=-80))
packet=dict(version=2,site='mobile',host=phone,complete=True,
            metrics=[battery,wifi,dict(id='Memory',unit='percent',value=None)])
api('ingest',agent,packet,204)
row=api('dashboard?q='+phone)['rows'][0]
assert row['state']=='UNKNOWN' and row['value'] is None
assert not api('checks/'+str(row['id']))['history']
device=api('hosts?site=mobile&q='+phone)[0]
hp='hosts/'+str(device['id'])
def readings():
    return {x['name']:x for x in api(hp)['services']}
values=readings()
assert values['Battery']['state']=='OK'
assert values['WiFi']['state']=='CRIT' and values['WiFi']['unit']=='dBm'
api('ingest',agent,dict(packet,metrics=[battery,battery]),400)
api('ingest',agent,dict(packet,version=3),400)
battery['value']=10
api('ingest',agent,dict(packet,complete=False,metrics=[battery]),204)
assert readings()['Battery']['state']=='CRIT' and readings()['WiFi']['misses']==0
print('PASS v2 optional sensors, inverse thresholds, unit labels and partial inventory')

# Replaying an old CRIT must not modify live state, acknowledgement or freshness.
live=dict(site='backfill',host=phone,cpu=14,memory=11,disk=15)
stamp=int(time.time()*1000)
api('ingest',agent,live,204,{'X-HW-Sample-Ms':str(stamp)})
current=next(x for x in api('dashboard?site=backfill&q='+phone)['rows'] if x['service']=='CPU')
detail='checks/'+str(current['id'])
headers={'X-HW-Sample-Ms':str(stamp-300000)}
for _ in range(2):
    api('replay',agent,dict(live,cpu=98),204,headers)
api('replay',agent,dict(live,cpu=98),204,dict(headers,**{'X-HW-Sample-Ms':str(stamp)}))
result=api(detail)
assert result['check']['seen']==current['seen'] and result['check']['state']=='OK'
assert [x['value'] for x in result['history']]==[98,14]
api('replay',agent,live,400,{})
print('PASS hybrid transport, replay deduplication, historical timestamps and freshness')

# Rules take effect on the next live update. Acknowledgements do not produce alerts.
rule_path=detail+'/rule'
rule=dict(unit='%',warn=25,crit=10,revision=0)
api(rule_path,agent,rule,401)
api(rule_path,admin,dict(rule,warn=10),400)
api(rule_path,admin,rule,204)
api(rule_path,admin,rule,409)
api('ingest',agent,live,204)
assert api(detail)['check']['state']=='WARN'
api('ingest',agent,live,204)
api('notifications',agent,expect=401)
def alerts():
    return [x for x in api('notifications')['items'] if x['check_id']==current['id']]
assert len(alerts())==1 and alerts()[0]['state']=='WARN'
api(rule_path,admin,dict(unit='%',warn=None,crit=None,revision=1),204)
api('ingest',agent,live,204)
assert api(detail)['check']['state']=='OK'
assert [x['state'] for x in alerts()]==['OK','WARN']
alert_id=alerts()[0]['id']
unread=api('notifications')['unread']
for _ in range(2):
    api('notifications/'+str(alert_id)+'/read',admin,{},204)
assert api('notifications')['unread']==unread-1
print('PASS service thresholds, rule conflicts, recovery, deduplication and notification read status')

cfg=api('hosts?site=mobile&q='+phone)[0]
bake='hosts/'+str(cfg['id'])+'/profile'
recipe=dict(revision=cfg['revision'],interval=60,plugins=['queue'])
api(bake,agent,recipe,401)
api(bake,admin,dict(recipe,revision=0),409)
api(bake,admin,dict(recipe,plugins=['invalid/name']),400)
profile=api(bake,admin,recipe)
assert profile==dict(recipe,site='mobile',host=phone,mode='push',version=1)
print('PASS host-specific deployment profile, revision checks and plugin selection')

api('workers',agent,expect=401)
workers=api('workers')
assert isinstance(workers,list)
if os.getenv('TEST_PULL')=='1':
    assert any(w['online'] and 'lab' in w['sites'] for w in workers)
print('PASS authenticated polling worker health and site assignment')

api('reports',agent,expect=401)
summary=api('reports?site=backfill')
assert summary['total']==1 and summary['sites'][0]['health']=='OK'
r=summary['rows'][0]
# Four live reports with three metrics each. CPU was WARN twice. Replays have no evaluated state.
assert r['active']==3 and r['samples']==12 and r['ok_pct']==83.33 and r['last_problem']
assert not api('reports?site=backfill&page=1')['rows']
assert api('reports?site=mobile')['sites'][0]['unknown']==1
print('PASS site rollup, inventory pagination and evaluated sample report')

# Stage 3. Native NOC Command Center and pure-Rust XLSX historical exporter.
for page_path in ('/noc', '/export'):
    with u.urlopen(u.Request(url + page_path), timeout=10) as resp:
        assert resp.status == 200 and len(resp.read()) > 1000
        assert resp.headers.get('x-frame-options') == 'SAMEORIGIN'
        assert resp.headers.get('content-security-policy') == "frame-ancestors 'self'"
        assert resp.headers.get('x-content-type-options') == 'nosniff'

api('noc/overview', agent, expect=401)
if os.getenv('VIEWER_TOKEN') and os.getenv('OPERATOR_TOKEN'):
    assert api('noc/overview', os.environ['VIEWER_TOKEN'])['role'] == 'viewer'
    api('noc/contacts', os.environ['VIEWER_TOKEN'], dict(hostName=phone, deviceType='INFRA'), 403)
    api('noc/settings', os.environ['VIEWER_TOKEN'], dict(alertRules=dict(timezoneOffsetHours=7)), 403)
    api('noc/settings', os.environ['OPERATOR_TOKEN'], dict(alertRules=dict(timezoneOffsetHours=7)), 403)
    api('noc/acknowledge', os.environ['VIEWER_TOKEN'], dict(id='0', kind='SERVICE', hostName=phone, comment='denied'), 403)

ov = api('noc/overview')
assert ov['summary']['hostsTotal'] >= 1 and ov['connection']['engine'] == 'rustmon-native'

api('noc/contacts', admin, dict(
    hostName=phone,
    deviceType='INFRA',
    pic=dict(name='Budi', email='budi@example.invalid', telegramChatId='', whatsappNumber='62811111111'),
    itOps=dict(name='', email='', telegramChatId='', whatsappNumber=''),
    supervisor=dict(name='', email='', telegramChatId='', whatsappNumber=''),
))
ov2 = api('noc/overview')
assert any(h['host'] == phone and h['deviceCategory'] == 'INFRA' for h in ov2['hosts'])
api('noc/contacts?hostName=' + phone, admin, None, 200, None, 'DELETE')

saved = api('noc/settings', admin, dict(
    smtp=dict(enabled=False, password='SmokeSecretPassword123'),
    alertRules=dict(timezoneOffsetHours=7, nocScheduleTimes=['08:00']),
))
assert saved['ok'] is True
cfg_raw = api('noc/settings')
assert cfg_raw['smtp']['hasPassword'] is True
assert 'SmokeSecretPassword123' not in json.dumps(cfg_raw)

api('ingest', agent, dict(live, cpu=97), 204)
cpu_chk = next(x for x in api('dashboard?site=backfill&q=' + phone)['rows'] if x['service'] == 'CPU')
assert cpu_chk['state'] == 'CRIT'
api('noc/acknowledge', admin, dict(id='svc:' + str(cpu_chk['id']), kind='SERVICE', hostName=phone, serviceDescription='CPU', comment='noc smoke ack'))
assert api('checks/' + str(cpu_chk['id']))['check']['ack'] == 'noc smoke ack'

cat = api('export/catalog')
assert len(cat['hosts']) >= 1 and len(cat['services']) >= 1
cmp_data = api('export/compare?host=' + phone + '&start=' + str(int(time.time()) - 3600) + '&end=' + str(int(time.time()) + 60))
assert len(cmp_data['timestamps']) >= 1 and len(cmp_data['series']) >= 1

dl_req = u.Request(url + '/api/export/download?format=xlsx&scope=full&rrd=1&host=' + phone, headers={'Authorization': 'Bearer ' + admin})
with u.urlopen(dl_req, timeout=15) as resp:
    assert resp.status == 200
    xlsx_bytes = resp.read()
with zipfile.ZipFile(io.BytesIO(xlsx_bytes)) as zf:
    assert zf.testzip() is None
    names = zf.namelist()
    assert 'xl/workbook.xml' in names and 'xl/charts/chart1.xml' in names

print('PASS native NOC Command Center, Cardbook RBAC, settings masking, ACK, and XLSX charts')

# Stage 4. Checkmk Ultimate API, SOFT/HARD transitions, HW/SW inventory, saved views & idempotent bulk actions.
api('ingest', agent, dict(live, cpu=14), 204)
chk_meta = api('checks/' + str(cpu_chk['id']))['check']
api('checks/' + str(cpu_chk['id']) + '/rule', admin, dict(unit='%', warn=None, crit=None, revision=chk_meta['rule_revision'], max_attempts=3), 204)
notifs_before = len([x for x in api('notifications')['items'] if x['check_id'] == cpu_chk['id']])
api('ingest', agent, dict(live, cpu=99), 204)
c1 = api('checks/' + str(cpu_chk['id']))['check']
assert (c1['state'], c1['state_type'], c1['attempt'], c1['max_attempts']) == ('CRIT', 'SOFT', 1, 3)
assert len([x for x in api('notifications')['items'] if x['check_id'] == cpu_chk['id']]) == notifs_before
api('ingest', agent, dict(live, cpu=99), 204)
c2 = api('checks/' + str(cpu_chk['id']))['check']
assert (c2['state_type'], c2['attempt']) == ('SOFT', 2)
assert len([x for x in api('notifications')['items'] if x['check_id'] == cpu_chk['id']]) == notifs_before
api('ingest', agent, dict(live, cpu=99), 204)
c3 = api('checks/' + str(cpu_chk['id']))['check']
assert (c3['state_type'], c3['attempt']) == ('HARD', 3)
assert len([x for x in api('notifications')['items'] if x['check_id'] == cpu_chk['id']]) == notifs_before + 1

inv_packet = dict(packet, inventory=dict(hardware=dict(arch='arm64'), software=dict(os='Android 15', agent_version='3.0.0')))
api('ingest', agent, inv_packet, 204)
uh = api('ultimate/hosts?site=mobile&q=' + phone)
assert uh['matches'] == 1 and uh['rows'][0]['has_inventory'] is True
hs = api('ultimate/hosts/' + str(uh['rows'][0]['id']) + '/services')
assert hs['inventory']['tree']['software']['os'] == 'Android 15'

series_24 = api('ultimate/checks/' + str(cpu_chk['id']) + '/series?range=24h')
series_7d = api('ultimate/checks/' + str(cpu_chk['id']) + '/series?range=7d')
assert series_24['stats']['count'] >= 1 and series_7d['range'] == '7d'

sr = api('ultimate/search?q=All%20Hosts')
assert any(x['label'] == 'Monitor: All Hosts' for x in sr['navigation'])

sv = api('ultimate/views', admin, dict(name='Smoke View', scope=dict(mode='allHosts', site='mobile')))
assert any(v['id'] == sv['id'] for v in api('ultimate/views'))
api('ultimate/views/' + str(sv['id']), admin, None, 204, None, 'DELETE')

idem = 'smoke-bulk-' + uuid.uuid4().hex[:16]
prev = api('ultimate/bulk/preview', admin, dict(action='ack', check_ids=[cpu_chk['id']]))
assert prev['target_count'] == 1
b1 = api('ultimate/bulk/apply', admin, dict(action='ack', check_ids=[cpu_chk['id']], comment='bulk smoke ack', idempotency_key=idem))
b2 = api('ultimate/bulk/apply', admin, dict(action='ack', check_ids=[cpu_chk['id']], comment='bulk smoke ack', idempotency_key=idem))
assert b1['replayed'] is False and b1['affected'] == 1 and b2['replayed'] is True and b2['affected'] == 1

dt_res = api('ultimate/bulk/apply', admin, dict(action='downtime', check_ids=[cpu_chk['id']], comment='smoke dt', duration_minutes=30, idempotency_key='dt-' + uuid.uuid4().hex[:16]))
assert dt_res['affected'] == 1
dt_list = api('ultimate/downtimes')
assert any(d['comment'] == 'smoke dt' for d in dt_list)
dt_id = next(d['id'] for d in dt_list if d['comment'] == 'smoke dt')
api('ultimate/downtimes/' + str(dt_id), admin, None, 204, None, 'DELETE')

print('PASS Checkmk Ultimate API, SOFT/HARD alerts, HW/SW inventory, multi-range series, saved views & idempotent bulk actions')

# Stage 5. Batch ingest, Checkmk/Prometheus/OTLP adapters, rollout waves (auto-halt + rollback), storage & compliance.
batch_res = api('ingest/batch', agent, [
    dict(site='compat', host='batch-01', cpu=15, memory=22, disk=33),
    dict(site='compat', host='batch-02', cpu=82, memory=40, disk=44),
])
assert batch_res == dict(accepted=2, rejected=0), batch_res

cmk_raw = "<<<check_mk>>>\nVersion: 2.3.0\nAgentOS: linux\n<<<uptime>>>\n3600.0 100.0\n<<<df>>>\n/dev/sda1 ext4 100 50 50 50% /\n<<<mem>>>\nMemTotal: 1000 kB\nMemAvailable: 500 kB\n<<<cpu>>>\n1.00 0.50 0.25 1/50 1 2\n"
with u.urlopen(u.Request(url + '/api/ingest/checkmk?site=compat&host=cmk-01', data=cmk_raw.encode(), method='POST', headers={'Authorization': 'Bearer ' + agent}), timeout=10) as resp:
    assert resp.status == 204
assert api('dashboard?site=compat&q=cmk-01')['matches'] == 3

prom_raw = '# TYPE node_cpu_usage_percent gauge\nnode_cpu_usage_percent{app="web",cloud="aws",region="ap-southeast-1"} 42.5\n'
with u.urlopen(u.Request(url + '/api/ingest/prometheus?site=compat&host=prom-01', data=prom_raw.encode(), method='POST', headers={'Authorization': 'Bearer ' + agent}), timeout=10) as resp:
    assert resp.status == 204

otlp_payload = {
    'resourceMetrics': [{
        'resource': {'attributes': [
            {'key': 'service.name', 'value': {'stringValue': 'api-gw'}},
            {'key': 'host.name', 'value': {'stringValue': 'otel-01'}},
            {'key': 'cloud.provider', 'value': {'stringValue': 'gcp'}},
        ]},
        'scopeMetrics': [{'metrics': [{'name': 'system.cpu.utilization', 'unit': '%', 'gauge': {'dataPoints': [{'asDouble': 28.0}]}}]}]
    }]
}
for _ in range(2):
    assert api('ingest/otel', agent, otlp_payload)['accepted'] == 1
assert api('hosts?site=otel&q=otel-01')[0]['host'] == 'otel-01'

r_hosts = api('hosts?site=compat')
h_ids = [h['id'] for h in r_hosts][:2]
camp = api('ultimate/rollouts', admin, dict(name='Stage5 Rollout', target_version='4.0.0', host_ids=h_ids, batch_size=1, max_failure_pct=40))
assert camp['status'] == 'running' and camp['total_hosts'] == 2
rep1 = api('ultimate/rollouts/' + str(camp['id']) + '/report', admin, dict(host_id=h_ids[0], status='applied', message='ok'))
assert rep1['status'] == 'running'
rep2 = api('ultimate/rollouts/' + str(camp['id']) + '/report', admin, dict(host_id=h_ids[1], status='failed', message='simulated fail'))
assert rep2['status'] == 'halted' and rep2['rolled_back'] >= 1

st_info = api('ultimate/storage')
assert st_info['database_bytes'] > 0 and len(st_info['tables']) == 6
comp_info = api('ultimate/compliance?since_hours=24')
assert len(comp_info['audit_events']) >= 1 and comp_info['sla_summary']['rollout_campaigns'] >= 1
print('PASS batch ingest, Checkmk/Prometheus/OTLP adapters, rollout auto-rollback, storage & compliance APIs')

# Stage 6. v5.0.0 Setup workflows: SNMP rules, Service Discovery, Pending Changes (discard/activate) & Checkmk compat.
snmp_rule = api('ultimate/snmp-rules', admin, dict(
    name='smoke-snmp-rule',
    site='compat',
    host_pattern='cmk-*',
    snmp_version='v3',
    oid_profile='ifaces',
    interval_seconds=60,
    timeout_seconds=5,
))
assert snmp_rule['name'] == 'smoke-snmp-rule'
assert any(r['id'] == snmp_rule['id'] for r in api('ultimate/snmp-rules'))
chg_before = api('ultimate/changes')
assert chg_before['pending_count'] >= 1

disc = api('ultimate/hosts/' + str(h_ids[0]) + '/discover', admin, dict(checkmk_raw=cmk_raw, stage=True))
assert 'monitored' in disc and 'undecided' in disc and disc['staged'] is True

disc_res = api('ultimate/changes/discard', admin, {})
assert disc_res['discarded'] >= 1 and disc_res['status'] == 'discarded'

api('ultimate/snmp-rules/' + str(snmp_rule['id']), admin, None, 204, None, 'DELETE')
act_res = api('ultimate/changes/activate', admin, {})
assert act_res['activated'] >= 1 and act_res['status'] == 'activated'

compat_res = api('ultimate/checkmk/test', admin, dict(site='compat', host='cmk-preview', payload=cmk_raw))
assert compat_res['compatible'] is True and len(compat_res['discovered_services']) >= 3
print('PASS v5.0.0 Setup SNMP rules, service discovery, pending changes activate/discard & Checkmk compat')

# Stage 7. v6.0.0 Rust monitoring scheduler & state machine telemetry.
sched = api('ultimate/scheduler')
assert sched['config']['concurrency'] >= 1 and sched['config']['retry_base_secs'] >= 5
assert 'polls_attempted' in sched['stats'] and 'recoveries' in sched['stats']
assert sched['state_machine']['services_total'] >= 1 and isinstance(sched['failing_hosts'], list)
print('PASS v6.0.0 scheduler telemetry & state machine API')

# Stage 8. v7.0.0 Long-term SLA aggregation & retention policy management.
sla_30 = api('ultimate/sla?window=30d')
assert 0.0 <= sla_30['fleet_sla_pct'] <= 100.0 and sla_30['rollup_source'] == 'samples_hourly'
ret_before = api('ultimate/retention')
assert ret_before['policy']['raw_days'] >= 1 and ret_before['projection_10k_hosts']['hosts'] == 10000
ret_saved = api('ultimate/retention', admin, dict(raw_days=7, m5_days=30, hourly_days=365, daily_days=1465, audit_days=90))
assert ret_saved['policy']['daily_days'] == 1465
print('PASS v7.0.0 multi-range SLA aggregation & retention policy APIs')

# Stage 9. v8.0.0 Native single-binary AddOn parity matrix check.
parity_info = api('ultimate/addon-parity')
assert parity_info['external_containers_required'] == 0
assert parity_info['capabilities_verified'] == 16 and len(parity_info['matrix']) == 16
print('PASS v8.0.0 AddOn native parity matrix API')

# Stage 10. v9.0.0 Capacity projections, OMV guardrails & module cost profiles.
cap_info = api('ultimate/capacity')
assert cap_info['hardware_tiers']['omv_reference']['recommended_max_hosts'] <= 1500
assert any(p['scenario'] == 'target-10k-25svc' and p['reports_per_day'] == 14400000 for p in cap_info['projections'])
assert cap_info['endurance_24h_gate']['verified_in_repo'] is False
print('PASS v9.0.0 capacity projections & module cost API')

# Stage 11. v10.0.0 Production cutover waves & single notification authority gates.
wave = api('ultimate/cutover', admin, dict(
    wave_name='smoke-wave-01',
    site='compat',
    host_count=5,
    backup_snapshot='',
    approved_by='',
))
assert wave['status'] == 'pilot' and wave['notification_authority'] == 'checkmk'
hold_res = api('ultimate/cutover/' + str(wave['id']) + '/evaluate', admin, dict(drift_pct=0.1, p95_ms=80.0, duplicate_alerts=0))
assert hold_res['decision'] == 'hold' and hold_res['notification_authority'] == 'checkmk'
abort_res = api('ultimate/cutover/' + str(wave['id']) + '/evaluate', admin, dict(drift_pct=0.0, p95_ms=80.0, duplicate_alerts=1))
assert abort_res['decision'] == 'abort_rollback' and abort_res['notification_authority'] == 'checkmk'
wave_ready = api('ultimate/cutover', admin, dict(
    wave_name='smoke-wave-01',
    site='compat',
    host_count=5,
    backup_snapshot='backups/smoke.sql.gz',
    approved_by='admin-owner',
))
prom_res = api('ultimate/cutover/' + str(wave_ready['id']) + '/evaluate', admin, dict(drift_pct=0.2, p95_ms=95.0, duplicate_alerts=0))
assert prom_res['decision'] == 'promote' and prom_res['notification_authority'] == 'rustmon'
print('PASS v10.0.0 production cutover safety gates API')

# Stage 12. v10.1.0 Checkmk Raw username/password login, cookie auth, user CRUD & <<<local>>> summary pipeline.
import http.cookiejar as cj
jar = cj.CookieJar()
opener = u.build_opener(u.HTTPCookieProcessor(jar))
adm_user = os.getenv('ADMIN_USER', 'cmkadmin')
adm_pw = os.getenv('ADMIN_PASSWORD') or admin
login_req = u.Request(
    url + '/api/login',
    data=json.dumps({'username': adm_user, 'password': adm_pw}).encode(),
    method='POST',
    headers={'Content-Type': 'application/json'},
)
with opener.open(login_req, timeout=10) as lres:
    assert lres.status == 200
    lbody = json.loads(lres.read())
assert lbody['role'] == 'admin' and lbody['username'] == adm_user
assert any(c.name == 'rustmon_session' for c in jar), 'missing rustmon_session cookie'
with opener.open(u.Request(url + '/api/dashboard', method='GET'), timeout=10) as dres:
    assert dres.status == 200 and json.loads(dres.read())['actor'] == 'local/' + adm_user

users_before = api('ultimate/users')
assert any(x['username'] == adm_user for x in users_before)
op_name = 'op-' + uuid.uuid4().hex[:8]
created_u = api('ultimate/users', admin, dict(
    username=op_name,
    password='PassWord123!',
    role='operator',
    display_name='Operator Checkmk',
    enabled=True,
))
assert created_u['username'] == op_name and created_u['role'] == 'operator'
op_login = api('login', admin, dict(username=op_name, password='PassWord123!'))
api('ultimate/users/password', op_login['token'], dict(
    current_password='PassWord123!',
    new_password='NewPass456!',
), expect=204)
op_login2 = api('login', admin, dict(username=op_name, password='NewPass456!'))
assert op_login2['role'] == 'operator'
api('ultimate/users/' + str(created_u['id']), admin, expect=204, method='DELETE')

cmk_local_res = api('ultimate/checkmk/test', admin, dict(
    site='compat',
    host='srv-local-01',
    payload=(
        "<<<check_mk>>>\nVersion: 2.5.0p14\nAgentOS: windows\n"
        "<<<uptime>>>\n1800\n"
        "<<<local>>>\n"
        "0 \"Agent_Status\" - Agent: V1.3.8 | Role: Branch Client\n"
        "1 \"RAM_Usage\" ram_pct=78.5%;75;90 RAM 78.5% Used | Peak: 80%\n"
        "2 \"Health_Battery\" health=0%;40;20 Health: 0% | Remark: Battery Drop/Dead\n"
    ),
))
assert cmk_local_res['compatible'] is True
svcs_map = {s['service']: s for s in cmk_local_res['discovered_services']}
assert svcs_map['Agent_Status']['state'] == 'OK'
assert 'Branch Client' in svcs_map['Agent_Status']['summary']
assert svcs_map['RAM_Usage']['state'] == 'WARN'
assert svcs_map['Health_Battery']['state'] == 'CRIT'
print('PASS v10.1.0 local auth, cookie session, user CRUD & Checkmk <<<local>>> summary pipeline')

# Stage 13. v10.2.0 cached TTL/Hostname check, Accept All discovery, rule simulate/history/restore, scheduled .xlsx & host observations.
cached_payload = (
    "<<<check_mk>>>\nHostname: srv-cached-01\nVersion: 2.5.0p14\n"
    "<<<local:cached(1000,60):sep(0)>>>\n"
    "0 \"Cached_Svc\" val=1;5;10 Expired cache sample\n"
)
cached_res = api('ultimate/checkmk/test', admin, dict(site='compat', host='srv-cached-01', payload=cached_payload))
assert cached_res['discovered_services'][0]['state'] == 'UNKNOWN'
api('ultimate/checkmk/test', admin, dict(site='compat', host='srv-wrong-host', payload=cached_payload), expect=400)

acc_host = 'accept-' + uuid.uuid4().hex[:8]
api('ingest', agent, dict(site='compat', host=acc_host, cpu=25, memory=30, disk=20, services={'svc_a': 10, 'svc_b': 20}), 204)
acc_cfg = api('hosts?site=compat&q=' + acc_host)[0]
api('hosts/' + str(acc_cfg['id']) + '/services/accept-all', admin, dict(revision=0), expect=409)
acc_res = api('hosts/' + str(acc_cfg['id']) + '/services/accept-all', admin, dict(revision=acc_cfg['revision']))
assert acc_res['accepted'] == 2, acc_res

sim_host = 'rule-' + uuid.uuid4().hex[:8]
api('ingest', agent, dict(site='compat', host=sim_host, cpu=75, memory=30, disk=20), 204)
sim_chk = next(x for x in api('dashboard?site=compat&q=' + sim_host)['rows'] if x['service'] == 'CPU')
sim_res = api('checks/' + str(sim_chk['id']) + '/rule/simulate', admin, dict(unit='%', warn=70, crit=90, include_peers=False))
assert sim_res['changed_count'] == 1 and sim_res['items'][0]['predicted_state'] == 'WARN'
assert api('checks/' + str(sim_chk['id']))['check']['rule_revision'] == 0

api('checks/' + str(sim_chk['id']) + '/rule', admin, dict(unit='%', warn=70, crit=90, revision=0), 204)
hist1 = api('checks/' + str(sim_chk['id']) + '/rule/history')
assert hist1['effective_source'] == 'custom' and len(hist1['activations']) >= 1
act_id = hist1['activations'][0]['activation']
rest_res = api('checks/' + str(sim_chk['id']) + '/rule/restore', admin, dict(activation=act_id))
assert rest_res['restored'] == 1
hist2 = api('checks/' + str(sim_chk['id']) + '/rule/history')
assert hist2['effective_source'] == 'agent'

sched_name = 'smoke-sched-' + uuid.uuid4().hex[:6]
sched_row = api('export/schedules', admin, dict(name=sched_name, scope='full', host_filter=sim_host, window_days=1, tz_offset_hours=7, daily_hour=7, daily_minute=0, weekdays_only=False))
run_res = api('export/schedules/' + str(sched_row['id']) + '/run', admin, {})
assert run_res['has_workbook'] is True and run_res['last_size_bytes'] > 500
with u.urlopen(u.Request(url + '/api/export/schedules/' + str(sched_row['id']) + '/download', headers={'Authorization': 'Bearer ' + admin}), timeout=15) as sresp:
    assert sresp.status == 200
    sbytes = sresp.read()
with zipfile.ZipFile(io.BytesIO(sbytes)) as szf:
    assert szf.testzip() is None and 'xl/workbook.xml' in szf.namelist()
api('export/schedules/' + str(sched_row['id']), admin, expect=204, method='DELETE')

obs_cfg = api('hosts?site=compat&q=' + sim_host)[0]
api('hosts/' + str(obs_cfg['id']) + '/observations', admin, dict(revision=obs_cfg['revision'], state='UP'), 204)
obs_out = api('hosts/' + str(obs_cfg['id']) + '/observations')
assert len(obs_out['observations']) >= 1 and 'gap_seconds' in obs_out['sla_24h']
chk_sla = api('checks/' + str(sim_chk['id']))['sla']
assert 'unknown_state_seconds' in chk_sla and 'gap_seconds' in chk_sla
with u.urlopen(u.Request(url + '/api/metrics', headers={'Authorization': 'Bearer ' + admin}), timeout=10) as mresp:
    mbody = mresp.read().decode()
    assert mresp.status == 200 and 'rustmon_ingested_reports_total' in mbody
with u.urlopen(u.Request(url + '/api/checks/' + str(sim_chk['id']) + '/xlsx?days=1', headers={'Authorization': 'Bearer ' + admin}), timeout=15) as cxresp:
    assert cxresp.status == 200
    with zipfile.ZipFile(io.BytesIO(cxresp.read())) as cxzf:
        assert cxzf.testzip() is None and 'xl/workbook.xml' in cxzf.namelist()
hc_before = api('hosts/' + str(obs_cfg['id']) + '/history')
chg_res = api('host-changes', admin, dict(items=[dict(id=obs_cfg['id'], revision=obs_cfg['revision'], alias='Group Alias')]))
assert chg_res['updated'] == 1
hc_after = api('hosts/' + str(obs_cfg['id']) + '/history')
assert len(hc_after['revisions']) >= len(hc_before['revisions']) + 1
rest_host = api('hosts/' + str(obs_cfg['id']) + '/restore', admin, dict(revision=hc_after['current']['revision'], target_revision=hc_after['revisions'][0]['revision']))
assert rest_host['revision'] == hc_after['current']['revision'] + 1
print('PASS v10.2.0 Checkmk cached TTL, Accept All, rule simulate/restore, scheduled XLSX, host observations, metrics & config history')

# Stage 14. mTLS Agent CA, OTT registration token, CA rotation, and encrypted backup/restore.
ca_info = api('agent/ca')
assert ca_info['generation'] >= 1 and len(ca_info['sha256_hex']) == 64
minted = api('agent/tokens', admin, dict(site='compat', host=sim_host, ttl_secs=300))
assert len(minted['token']) >= 32 and minted['host'] == sim_host
rotated_ca = api('agent/ca/rotate', admin, dict(overlap_secs=86400))
assert rotated_ca['generation'] == ca_info['generation'] + 1 and rotated_ca['active_overlap_count'] >= 1
ca_backup = api('agent/ca/backup', admin, dict(passphrase='smoke-ca-passphrase-2026'))
restored_ca = api('agent/ca/restore', admin, dict(passphrase='smoke-ca-passphrase-2026', backup=ca_backup))
assert restored_ca['ca_id'] == rotated_ca['ca_id']
print('PASS mTLS Agent CA, registration token, rotation & encrypted backup/restore')

# Stage 15. Native 2FA TOTP toggle, Google OIDC toggle, Auditor/Superadmin RBAC, and contact-gated reset.
with u.urlopen(url + '/api/auth/providers', timeout=8) as pr:
    pdata = json.loads(pr.read().decode())
    assert pdata['local_login_enabled'] is True and 'auditor' in pdata['roles'] and 'superadmin' in pdata['roles']
aud_name = 'auditor-' + uuid.uuid4().hex[:6]
aud_u = api('ultimate/users', admin, dict(username=aud_name, password='PassWord123!', role='auditor', display_name='Auditor', email='aud@example.local', whatsapp='+628111111111', enabled=True))
assert aud_u['role'] == 'auditor' and aud_u['whatsapp'] == '+628111111111'
aud_login = api('login', admin, dict(username=aud_name, password='PassWord123!'))
api('audit', aud_login['token'])
api('hosts', aud_login['token'], dict(site='ci', host='aud-deny', alias='No', mode='push', status='enabled'), 403)
api('auth/settings', admin, dict(totp_enabled=True, google_login_enabled=False, password_reset_enabled=True, google_client_id='', google_client_secret='', google_hosted_domain='', google_public_origin=''))
enr = api('auth/2fa/enroll', aud_login['token'], dict(current_password='PassWord123!'))
assert len(enr['secret_base32']) >= 16 and '<svg' in enr['qr_svg'] and len(enr['backup_codes']) == 10
api('auth/settings', admin, dict(totp_enabled=False, google_login_enabled=False, password_reset_enabled=True, google_client_id='', google_client_secret='', google_hosted_domain='', google_public_origin=''))
api('ultimate/users/' + str(aud_u['id']), admin, expect=204, method='DELETE')
print('PASS auth toggles (2FA/Google), Auditor/Superadmin RBAC, contact & 2FA enrollment')
