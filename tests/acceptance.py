"""Windows M1/M2 with owned daemons; no resident state or provider data."""
import ctypes as c,json,os,socket,subprocess,sys,time,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(sys.argv[1]);OUT.mkdir(parents=True,exist_ok=True)
EXE=Path(sys.argv[2]);MB=Path(sys.argv[3]);MROOT=Path(sys.argv[4])
sys.path[:0]=[str(ROOT/'python'),str(MROOT/'python'),str(MROOT/'tests')]
from registry import Client,Refusal,frame
from integration import Server
k=c.WinDLL('kernel32',use_last_error=True)
k.GetProcessTimes.argtypes=[c.c_void_p]+[c.POINTER(c.c_ulonglong)]*4;k.GetProcessTimes.restype=c.c_int
def identity(p):
    a,b,d,e=[c.c_ulonglong() for _ in range(4)]
    assert k.GetProcessTimes(int(p._handle),*[c.byref(x) for x in (a,b,d,e)])
    return a.value
def write(name,value):(OUT/name).write_text(json.dumps(value,indent=2),encoding='utf8')
def refused(call,code):
    try:call()
    except Refusal as e:assert e.code==code,(e.code,code);return e.name
    raise AssertionError('expected refusal')
def host():return subprocess.Popen([sys.executable,'-c','import time;time.sleep(300)'])
def wait(check,seconds=1):
    start=time.perf_counter()
    while time.perf_counter()-start<seconds:
        value=check()
        if value:return time.perf_counter()-start,value
        time.sleep(.01)
    raise AssertionError('bounded wait failed')
server=reg=None;hosts=[];peer=None
try:
    server=Server(MB,OUT/'membus-state',OUT/'membus.txt','pipe',flags=('--heartbeat-ms','0'))
    address='\\\\.\\pipe\\LOCAL\\registry-test-'+str(uuid.uuid4())
    log=(OUT/'registry.txt').open('w')
    reg=subprocess.Popen([str(EXE),'serve','pipe',address,'--membus-pipe',server.address,'registry-test'],stdout=log,stderr=log)
    for _ in range(100):
        try:peer=Client(address,timeout=5);break
        except (OSError,ConnectionError):time.sleep(.05)
    assert peer is not None
    base=peer.health();h=host();hosts.append(h);created=identity(h)
    tags=' {"unexpected-provider-key":1.00e2,"nested":{"λ":[true,null,"x"]}} '
    a=peer.register('a',h.pid,tags,creation_filetime=created,op_id='a-up')
    record=a['record'];assert record['revision']==1 and record['generation']==1
    assert record['registrations'][0]['tags_bytes']==tags
    assert record['registrations'][0]['tags']==json.loads(tags)
    assert peer.get('a')['record']['state']=='up'
    assert peer.register('a',h.pid,tags,creation_filetime=created,op_id='a-up')['revision']==1
    implicit=peer.register('implicit',h.pid,tags)
    assert peer.register('implicit',h.pid,tags,creation_filetime=created)['revision']==implicit['revision']
    checks={}
    checks['changed_op_id']=refused(lambda:peer.register('a',h.pid,'{}',op_id='a-up'),14)
    checks['stale']=refused(lambda:peer.get('a',expected_revision=0),12)
    checks['duplicate_tags']=refused(lambda:peer.register('bad',h.pid,'{"x":1,"x":2}'),3)
    checks['oversize']=refused(lambda:peer.register('bad',h.pid,'{"x":"'+'x'*65536+'"}'),4)
    checks['expired']=refused(lambda:peer.register('bad',h.pid,deadline_ms=0),5)
    checks['integer_type']=refused(lambda:peer.register('bad',h.pid,expected_revision='1'),3)
    checks['wrong_creation']=refused(lambda:peer.register('bad',h.pid,creation_filetime=created-1),1002)
    checks['unknown_pid']=refused(lambda:peer.register('bad',4294967295),1002)
    checks['protected_pid']=refused(lambda:peer.register('bad',4),1002)
    checks['not_registered']=refused(lambda:peer.get('bad'),1001)
    protected=json.loads(json.dumps(record));protected['id']='protected-head';protected['process']={'pid':4,'creation_filetime':1};protected['registrations'][0]['process']=protected['process']
    server.client.put('registry-test','head/'+b'protected-head'.hex(),json.dumps(protected).encode(),ack=1,op_id='seed-protected-head')
    assert peer.get('protected-head')['record']['process_state']=='unknown'
    checks['oversize_id']=refused(lambda:peer.register('x'*385,h.pid),3)
    cli=json.loads(subprocess.check_output([str(EXE),'get','a','--endpoint',address,'--deadline-ms','5000'],text=True));assert cli['record']['registrations'][0]['tags_bytes']==tags
    golden={'id':'λ\b\f','tags_bytes':tags}
    actual=subprocess.check_output([str(EXE),'golden',json.dumps(golden,ensure_ascii=False,sort_keys=True,separators=(',',':'))],text=True).strip()
    assert actual==frame(2,7,golden).hex()
    write('m1-acceptance.json',{'passed':True,'checks':checks,'golden_hex':actual,'tags_bytes':tags,'record':record,'identity':{'pid':h.pid,'created':created},'baseline':base})
    peer.register('b',h.pid,tags,creation_filetime=created,op_id='b-up')
    before=peer.health();assert before['watcher_handles']==1,before
    peer.unregister('a',h.pid,created,op_id='a-end')
    assert peer.get('a')['record']['state']=='down' and peer.get('b')['record']['state']=='up'
    assert peer.health()['watcher_handles']==1
    h.kill();h.wait(5)
    elapsed,health=wait(lambda:(x if (x:=peer.health())['watcher_handles']==0 and x['native_handle_count']<=base['native_handle_count'] else None))
    _,down=wait(lambda:(x if (x:=peer.get('b')['record']).get('down_basis')=='kernel_wait_exact_identity' else None),5)
    assert down['process']['pid']==h.pid and down['process']['creation_filetime']==created
    assert peer.get('a')['record']['process_state']=='down'
    h2=host();hosts.append(h2);c2=identity(h2)
    new=peer.register('b',h2.pid,'{"new":true}',creation_filetime=c2,op_id='b-generation2')['record']
    assert new['generation']==2 and len(new['registrations'])==1
    assert new['registrations'][0]['tags_bytes']=='{"new":true}'
    # Wrong old creation time with current PID models the identity-reuse guard.
    checks['reuse_guard']=refused(lambda:peer.register('reuse',h2.pid,creation_filetime=c2-1),1002)
    # Model a persisted old generation whose numeric PID belongs to today's
    # actual kernel process; no creation-time assertion is trusted from storage.
    stale=json.loads(json.dumps(record));stale['id']='reused-head';stale['process']={'pid':h2.pid,'creation_filetime':c2-1};stale['registrations'][0]['process']=stale['process'];stale['registrations'][0]['tags_bytes']='{"old":true}'
    server.client.put('registry-test','head/'+b'reused-head'.hex(),json.dumps(stale).encode(),ack=1,op_id='seed-old-generation')
    assert peer.get('reused-head')['record']['process_state']=='down'
    replacement=peer.register('reused-head',h2.pid,'{"replacement":true}',creation_filetime=c2,op_id='reuse-replacement')['record']
    assert replacement['generation']==2 and all(r['tags_bytes']!='{"old":true}' for r in replacement['registrations'])
    before_conflict=peer.register('recovery',h2.pid,'{"original":1}',creation_filetime=c2,op_id='recovery-base')['record']
    server.client.put('registry-test','head/'+b'recovery'.hex(),json.dumps(before_conflict).encode(),ack=1,op_id='competing-head-version')
    refused(lambda:peer.register('recovery',h2.pid,'{"orphan":1}',creation_filetime=c2,expected_revision=1,op_id='conflicting-publication'),12)
    recovered=peer.register('recovery',h2.pid,'{"recovered":1}',creation_filetime=c2,expected_revision=1,op_id='after-conflict')['record']
    assert recovered['revision']==2 and recovered['registrations'][0]['tags_bytes']=='{"recovered":1}'
    launcher=host();hosts.append(launcher);lc=identity(launcher)
    pending=peer.call('register_launcher',id='joined',pid=launcher.pid,creation_filetime=lc,tags_bytes='{"launch":1}',registration_id='launcher')['record']
    assert pending['state']=='pending' and pending['event']['kind']=='launcher-pending'
    joined=peer.register('joined',h2.pid,'{"runtime":2}',creation_filetime=c2,registration_id='runtime')['record']
    assert joined['state']=='up' and len(joined['registrations'])==2
    assert {x['tags_bytes'] for x in joined['registrations']}=={'{"launch":1}','{"runtime":2}'}
    h2.kill();h2.wait(5)
    wait(lambda:peer.get('joined')['record']['state']=='down',5)
    h3=host();hosts.append(h3);c3=identity(h3)
    moved=peer.register('joined',h3.pid,'{"runtime":3}',creation_filetime=c3,registration_id='runtime')['record']
    assert moved['generation']==2 and len(moved['registrations'])==2
    assert moved['registrations'][0]['tags_bytes']=='{"launch":1}'
    launcher.kill();launcher.wait(5)
    _,joined_down=wait(lambda:(x if (x:=peer.get('joined')['record'])['registrations'][0]['state']=='down' else None))
    assert joined_down['state']=='up' and joined_down['event']['kind']=='registration-down'
    h3.kill();h3.wait(5)
    _,final=wait(lambda:(x if (x:=peer.get('joined')['record'])['state']=='down' else None))
    elapsed2,health2=wait(lambda:(x if (x:=peer.health())['watcher_handles']==0 and x['native_handle_count']<=base['native_handle_count'] else None))
    write('m2-acceptance.json',{'passed':True,'two_ids_one_watcher':before,'one_end_kept_b_up':True,'kernel_down':down,'generation2':new,'identity_reuse_method':'wrong creation time asserted against a live current PID; actual numeric PID recycling not forced','access_denied_or_protected_pid':checks['protected_pid'],'baseline':base,'returned_baseline':health,'returned_baseline_ms':elapsed*1000,'joined':joined,'launcher_end_preserved_host':joined_down,'joined_final':final,'final_handles':health2,'final_handle_return_ms':elapsed2*1000,'logical_membus_state_bytes':sum(p.stat().st_size for p in (OUT/'membus-state').rglob('*') if p.is_file())})
    write('fixture-address.json',{'address':address,'pid':reg.pid,'membus_pipe':server.address})
finally:
    if peer:peer.close()
    for p in hosts:
        if p.poll() is None:p.kill();p.wait(5)
    if reg and reg.poll() is None:reg.kill();reg.wait(5)
    if server:server.stop()
