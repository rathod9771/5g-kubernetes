"""Default-inactive disposable staging coordinator; not a live OSM integration.

Trusted coordinator owns this database. API writers must not have filesystem or
RBAC access to change the guard. An allowed admission remains outstanding until
trusted post-write readback confirms its intent. Expiry alone never hands off an
in-flight or ambiguous operation. There is deliberately no force-unlock API.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from contextlib import contextmanager


class FenceBlocked(RuntimeError):
    pass


def intent_digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


class Fence:
    def __init__(self,path,*,clock=time.monotonic,boot_id=None):
        self.path=Path(path);self.clock=clock
        self.boot=boot_id or Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        parent=self.path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.getuid() or parent.st_mode&0o077:
            raise FenceBlocked('PRIVATE_COORDINATOR_DIRECTORY_REQUIRED')
        if self.path.is_symlink():raise FenceBlocked('SYMLINK_DATABASE')
        if not self.path.exists():
            fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
            with self.db() as db:
                db.execute('CREATE TABLE lease(epoch INTEGER,owner TEXT,deadline REAL,boot TEXT)')
                db.execute('INSERT INTO lease VALUES(0,NULL,0,?)',(self.boot,))
                db.execute('CREATE TABLE operations(uid TEXT PRIMARY KEY,epoch INTEGER,principal TEXT,target TEXT,intent TEXT,result TEXT)')
        st=self.path.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:raise FenceBlocked('UNSAFE_DATABASE_OWNERSHIP')
        self.identity=(st.st_dev,st.st_ino)
        with self.db() as db:
            if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise FenceBlocked('DATABASE_INTEGRITY')
            if db.execute('SELECT boot FROM lease').fetchone()[0]!=self.boot:raise FenceBlocked('BOOT_ID_CHANGED')

    @contextmanager
    def db(self):
        st=self.path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:
            raise FenceBlocked('UNSAFE_DATABASE_OWNERSHIP')
        if hasattr(self,'identity') and (st.st_dev,st.st_ino)!=self.identity:
            raise FenceBlocked('DATABASE_IDENTITY_CHANGED')
        db=sqlite3.connect(self.path,timeout=1)
        try:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE');yield db;db.commit()
        except sqlite3.OperationalError as error:
            db.rollback()
            if 'locked' in str(error).lower() or 'busy' in str(error).lower():
                raise FenceBlocked('COORDINATOR_BUSY') from None
            raise
        except BaseException:db.rollback();raise
        finally:db.close()

    def now(self):
        v=self.clock()
        if type(v) not in (int,float) or not math.isfinite(v) or v<0:raise FenceBlocked('INVALID_CLOCK')
        return v

    @staticmethod
    def pending(db):return db.execute('SELECT count(*) FROM operations WHERE result IS NULL').fetchone()[0]

    @staticmethod
    def principal(owner,epoch):return f'lab:writer:{owner}:{epoch}'

    def acquire(self,owner,ttl=30):
        if not isinstance(owner,str) or not re.fullmatch('[a-z][a-z0-9-]{0,39}',owner):raise FenceBlocked('INVALID_OWNER')
        if type(ttl) not in (int,float) or not math.isfinite(ttl) or not 0<ttl<=60:raise FenceBlocked('INVALID_TTL')
        with self.db() as db:
            epoch,current,deadline,boot=db.execute('SELECT * FROM lease').fetchone()
            if boot!=self.boot:raise FenceBlocked('BOOT_ID_CHANGED')
            now=self.now()
            if self.pending(db):raise FenceBlocked('OUTSTANDING_WRITE_REQUIRES_READBACK')
            if current and now<deadline:raise FenceBlocked('LEASE_BUSY')
            epoch+=1;db.execute('UPDATE lease SET epoch=?,owner=?,deadline=?',(epoch,owner,now+ttl))
            return {'owner':owner,'epoch':epoch,'principal':self.principal(owner,epoch),'deadline':now+ttl}

    def renew(self,owner,epoch,ttl=30):
        if type(ttl) not in (int,float) or not math.isfinite(ttl) or not 0<ttl<=60:raise FenceBlocked('INVALID_TTL')
        with self.db() as db:
            e,o,deadline,boot=db.execute('SELECT * FROM lease').fetchone()
            now=self.now()
            if (e,o,boot)!=(epoch,owner,self.boot) or now>=deadline:raise FenceBlocked('STALE_LEASE')
            db.execute('UPDATE lease SET deadline=?',(now+ttl,))

    def admit(self,principal,uid,target,intent):
        if not all(isinstance(x,str) and 0<len(x)<=200 for x in (principal,uid,target)):raise FenceBlocked('INVALID_REQUEST_IDENTITY')
        if not re.fullmatch('[0-9a-f]{64}',intent):raise FenceBlocked('INVALID_INTENT')
        with self.db() as db:
            epoch,owner,deadline,boot=db.execute('SELECT * FROM lease').fetchone()
            if boot!=self.boot or not owner or principal!=self.principal(owner,epoch) or self.now()>=deadline:raise FenceBlocked('STALE_OR_UNAUTHORIZED_WRITER')
            old=db.execute('SELECT epoch,principal,target,intent,result FROM operations WHERE uid=?',(uid,)).fetchone()
            if old:
                if old[:4]!=(epoch,principal,target,intent) or old[4] is not None:raise FenceBlocked('REQUEST_REUSE')
                return
            if self.pending(db):raise FenceBlocked('WRITE_ALREADY_IN_FLIGHT')
            if db.execute('SELECT count(*) FROM operations').fetchone()[0]>=256:raise FenceBlocked('OPERATION_BOUND')
            db.execute('INSERT INTO operations VALUES(?,?,?,?,?,NULL)',(uid,epoch,principal,target,intent))

    def complete(self,uid,observed_intent):
        """Trusted API response/readback path only; never exposed to API writers."""
        with self.db() as db:
            row=db.execute('SELECT intent,result FROM operations WHERE uid=?',(uid,)).fetchone()
            if not row or row[0]!=observed_intent:raise FenceBlocked('READBACK_MISMATCH')
            if row[1] is not None:raise FenceBlocked('ALREADY_COMPLETED')
            db.execute('UPDATE operations SET result=? WHERE uid=?',(observed_intent,uid))

    def rejected(self,uid,status):
        """Trusted terminal API response only. Timeouts/5xx remain quarantined."""
        if type(status) is not int or status not in (400,403,404,409,422):
            raise FenceBlocked('AMBIGUOUS_API_OUTCOME')
        with self.db() as db:
            row=db.execute('SELECT result FROM operations WHERE uid=?',(uid,)).fetchone()
            if not row or row[0] is not None:raise FenceBlocked('UNKNOWN_OR_COMPLETED_OPERATION')
            db.execute('UPDATE operations SET result=? WHERE uid=?',('API_REJECTED_'+str(status),uid))

    def release(self,owner,epoch):
        with self.db() as db:
            e,o,deadline,boot=db.execute('SELECT * FROM lease').fetchone()
            if (e,o,boot)!=(epoch,owner,self.boot):raise FenceBlocked('STALE_LEASE')
            if self.pending(db):raise FenceBlocked('OUTSTANDING_WRITE_REQUIRES_READBACK')
            db.execute('UPDATE lease SET owner=NULL,deadline=0')
