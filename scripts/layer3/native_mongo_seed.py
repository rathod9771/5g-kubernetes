"""Bounded OP_MSG insert into this experiment's no-route MongoDB only.
No JavaScript execution, external packages or sensitive stdout.
"""
import struct,socket,json,pathlib

def bson(d):
    out=b''
    for k,v in d.items():
        key=k.encode()+b'\0'
        if isinstance(v,bool): typ=8;data=bytes([v])
        elif isinstance(v,int):typ=16;data=struct.pack('<i',v)
        elif isinstance(v,str):typ=2;b=v.encode()+b'\0';data=struct.pack('<i',len(b))+b
        elif isinstance(v,list):typ=4;data=bson({str(i):x for i,x in enumerate(v)})
        elif isinstance(v,dict):typ=3;data=bson(v)
        else:raise ValueError('Unsupported fixture type')
        out+=bytes([typ])+key+data
    if len(out)>16384:raise ValueError('Fixture size limit')
    return struct.pack('<i',len(out)+5)+out+b'\0'

def receive(s,n):
    out=b''
    while len(out)<n:
        b=s.recv(n-len(out))
        if not b:raise ValueError('Incomplete database response')
        out+=b
    return out

def insert(path):
    d=json.loads(pathlib.Path(path).read_text())
    body=b'\0'*4+b'\0'+bson({'insert':'subscribers','documents':[d],'ordered':True,'$db':'open5gs'})
    with socket.create_connection(('127.0.0.1',27017),timeout=2) as s:
        s.sendall(struct.pack('<iiii',16+len(body),1,0,2013)+body)
        h=receive(s,16);length,_,reply,op=struct.unpack('<iiii',h)
        if not 21<length<=65536 or reply!=1 or op!=2013:raise ValueError('Unexpected database response')
        b=receive(s,length-16)
        # A standalone insert command must confirm exactly one inserted record,
        # not merely acknowledge transport. Reject any writeErrors/writeConcernError.
        if b'writeErrors\0' in b or b'writeConcernError\0' in b:raise ValueError('Database insert rejected')
        if b'\x01ok\x00'+struct.pack('<d',1.0) not in b or b'\x10n\x00'+struct.pack('<i',1) not in b:
            raise ValueError('Database insertion confirmation missing')
    print('ONE_PRIVATE_SYNTHETIC_RECORD_INSERTED')

if __name__=='__main__':
    import sys
    insert(sys.argv[1])
