"""Cause-bound, one-shot approval contract for disposable CI only.
The ephemeral test signer is NOT an authenticated human production approver.
This module has no Kubernetes client, command executor, or production authority.
"""
import hashlib,hmac,json,math,sqlite3
from contextlib import closing
from pathlib import Path

FIELDS={'incident_id','alarm_ref','cluster_uid','namespace_uid','service','target_uid','deployment_uid','scenario','cause','recommendation','operation','before','after','source_sha'}

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(plan):return hashlib.sha256(canonical(plan)).hexdigest()
def require(ok,code):
    if not ok:raise PermissionError(code)
def known(x):return isinstance(x,str) and 0<len(x)<=200 and x!='unknown' and all(ord(c)>=32 for c in x)
def validate_plan(p):
    require(isinstance(p,dict) and set(p)==FIELDS,'PLAN_FIELDS')
    require(all(known(p[k]) for k in FIELDS-{'before','after'}),'PLAN_IDENTITY')
    require((p['scenario'],p['cause'],p['recommendation'],p['operation'])==('du_failure','DU_CRASH_LOOP','INVESTIGATE_DU_CRASH_LOOP','RESTORE_ISOLATED_DU_COMMAND'),'NOT_ALLOWLISTED_RESEARCH_ACTION')
    require(p['before']==['srsdu','-c','/r41-deliberate-missing-config.yaml'] and p['after']==['bash','/mnt/srsran/du-init.sh'],'COMMAND_CONTRACT')
    require(p['service']=='r41-isolated-ran','WRONG_RESEARCH_SERVICE')
    require(len(p['source_sha'])==40 and all(c in '0123456789abcdef' for c in p['source_sha']),'SOURCE_SHA')

def sign(plan,key,*,now,nonce):
    validate_plan(plan);require(isinstance(key,bytes) and len(key)>=32 and known(nonce),'TEST_SIGNER_KEY_OR_NONCE')
    require(type(now) in (int,float) and math.isfinite(now),'APPROVAL_TIME')
    body={'issuer':'EPHEMERAL_CI_TEST_AUTHORITY','plan_sha256':digest(plan),'issued_at':now,'expires_at':now+120,'nonce':nonce}
    return {**body,'mac':hmac.new(key,canonical(body),hashlib.sha256).hexdigest()}

class Ledger:
    def __init__(self,path,key):
        self.path=Path(path);self.key=key
        require(isinstance(key,bytes) and len(key)>=32,'TEST_SIGNER_KEY')
        with closing(sqlite3.connect(self.path)) as c:
            c.execute('CREATE TABLE IF NOT EXISTS claims (nonce TEXT PRIMARY KEY, incident TEXT UNIQUE, service TEXT, plan TEXT, at REAL, status TEXT)');c.commit()
    def claim(self,plan,approval,current,*,now,isolated,emergency_stop):
        validate_plan(plan)
        require(isolated is True and emergency_stop is False,'ISOLATION_OR_EMERGENCY_GATE')
        require(isinstance(current,dict) and current==plan,'CURRENT_PLAN_DRIFT')
        require(isinstance(approval,dict) and set(approval)=={'issuer','plan_sha256','issued_at','expires_at','nonce','mac'},'APPROVAL_FIELDS')
        body={k:v for k,v in approval.items() if k!='mac'}
        require(approval['issuer']=='EPHEMERAL_CI_TEST_AUTHORITY' and approval['plan_sha256']==digest(plan) and known(approval['nonce']),'APPROVAL_BINDING')
        require(all(type(x) in (int,float) and math.isfinite(x) for x in (now,approval['issued_at'],approval['expires_at'])) and approval['issued_at']<=now<=approval['expires_at'] and 0<approval['expires_at']-approval['issued_at']<=120,'APPROVAL_EXPIRED_OR_FUTURE')
        require(isinstance(approval['mac'],str) and hmac.compare_digest(approval['mac'],hmac.new(self.key,canonical(body),hashlib.sha256).hexdigest()),'SIGNATURE_MISMATCH')
        with closing(sqlite3.connect(self.path,timeout=2,isolation_level=None)) as c:
            c.execute('BEGIN IMMEDIATE')
            require(not c.execute('SELECT 1 FROM claims WHERE nonce=? OR incident=? OR (service=? AND (at>? OR status IN (\'EXECUTING\',\'AMBIGUOUS\',\'APPLIED\')))',(approval['nonce'],plan['incident_id'],plan['service'],now-600)).fetchone(),'REPLAY_COOLDOWN_OR_OUTSTANDING')
            c.execute('INSERT INTO claims VALUES (?,?,?,?,?,?)',(approval['nonce'],plan['incident_id'],plan['service'],digest(plan),now,'EXECUTING'));c.execute('COMMIT')
        return digest(plan)
    def transition(self,approval,plan,old,new):
        require((old,new) in {('EXECUTING','APPLIED'),('EXECUTING','AMBIGUOUS'),('APPLIED','VERIFIED'),('APPLIED','AMBIGUOUS')},'EXECUTION_TRANSITION')
        with closing(sqlite3.connect(self.path,timeout=2)) as c:
            n=c.execute('UPDATE claims SET status=? WHERE nonce=? AND plan=? AND status=?',(new,approval['nonce'],digest(plan),old)).rowcount
            require(n==1,'CLAIM_NOT_BOUND');c.commit()
    def status(self,approval):
        with closing(sqlite3.connect(self.path)) as c:r=c.execute('SELECT status FROM claims WHERE nonce=?',(approval['nonce'],)).fetchone()
        return r[0] if r else 'NOT_CLAIMED'
