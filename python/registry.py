"""Standard-library registry/1 client; metadata bytes remain caller-owned."""
import json, socket, struct, time, uuid, sys,hashlib,os,ctypes
MAX_FRAME=256*1024
OP={'register':2,'unregister':3,'register_launcher':4,'get':5,'health':6}
CODES={1:'incompatible_version',2:'unsupported',3:'malformed',4:'too_large',5:'deadline',6:'busy',7:'capacity',12:'conflict',14:'op_id_mismatch',18:'dedup_full',1001:'not_registered',1002:'process_unknown',1003:'unavailable',1004:'incomplete'}
class Refusal(Exception):
    def __init__(self,code,detail):
        self.code=code;self.name=CODES.get(code,'unknown');self.detail=detail
        super().__init__(f'{self.name}: {detail}')
def payload(value):return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf8')
def frame(op,rid,value):
    b=struct.pack('<HHBQ',1,0,op,rid)+payload(value)
    return struct.pack('<I',len(b))+b
class Client:
    def __init__(self,address,timeout=5,membus_client_dir=None):
        self.address=address;self.timeout=timeout;self.rid=0;self._unusable=False;self.pipe=address.startswith('\\\\.\\pipe\\')
        if self.pipe:
            if membus_client_dir:sys.path.insert(0,membus_client_dir)
            from membus import Pipe
            self.channel=Pipe(address,int(time.time()*1000+timeout*1000))
        else:
            host,port=address.rsplit(':',1);self.channel=socket.create_connection((host,int(port)),timeout);self.channel.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        self.hello=self.exchange(1,{'protocol':'membus.registry/1'})
    def read(self,n,deadline):
        b=bytearray()
        while len(b)<n:
            if self.pipe:part=self.channel.io(None,n-len(b),deadline,False)
            else:self.channel.settimeout(max(.001,(deadline-time.time()*1000)/1000));part=self.channel.recv(n-len(b))
            if not part:raise ConnectionError('partial registry reply')
            b.extend(part)
        return bytes(b)
    def exchange(self,op,value):
        if self._unusable:raise ConnectionError('registry channel unusable; reconnect required')
        self.rid+=1;encoded=frame(op,self.rid,value)
        if len(encoded)>MAX_FRAME+4:raise Refusal(4,'client frame bound')
        budget=min(self.timeout*1000,max(1,value.get('deadline_ms',self.timeout*1000)))
        deadline=int(time.time()*1000+budget)
        # Preserve the original error; only a complete associated reply permits reuse.
        self._unusable=True
        if self.pipe:
            at=0
            while at<len(encoded):at+=self.channel.io(encoded[at:],len(encoded)-at,deadline,True)
        else:self.channel.settimeout(max(.001,budget/1000));self.channel.sendall(encoded)
        n,=struct.unpack('<I',self.read(4,deadline))
        if not 15<=n<=MAX_FRAME:raise ValueError('reply frame bound')
        b=self.read(n,deadline);major,minor,reply_op,rid,code=struct.unpack('<HHBQH',b[:15])
        if (major,minor,reply_op,rid)!=(1,0,op|128,self.rid):raise ValueError('reply association')
        # Decode explicitly so JSON cannot auto-detect other wire encodings.
        answer=json.loads(b[15:].decode('utf-8'))
        self._unusable=False
        if code:raise Refusal(code,answer)
        return answer
    def call(self,op,**fields):
        value={'op':op,'deadline_ms':int(self.timeout*1000),**fields}
        if op in ('register','register_launcher') and 'creation_filetime' not in value and os.name=='nt':
            k=ctypes.WinDLL('kernel32',use_last_error=True)
            k.OpenProcess.argtypes=[ctypes.c_uint,ctypes.c_int,ctypes.c_uint];k.OpenProcess.restype=ctypes.c_void_p
            k.GetProcessTimes.argtypes=[ctypes.c_void_p]+[ctypes.POINTER(ctypes.c_ulonglong)]*4;k.CloseHandle.argtypes=[ctypes.c_void_p]
            try:h=k.OpenProcess(0x1000,False,int(value['pid']))
            except (ValueError,TypeError,KeyError):h=None
            if h:
                try:
                    times=[ctypes.c_ulonglong() for _ in range(4)]
                    if k.GetProcessTimes(h,*[ctypes.byref(x) for x in times]):value['creation_filetime']=times[0].value
                finally:k.CloseHandle(h)
        if op in ('register','unregister','register_launcher'):value.setdefault('op_id','auto:'+hashlib.sha256(payload({k:v for k,v in value.items() if k not in ('deadline_ms','op_id')})).hexdigest())
        return self.exchange(OP[op],value)
    def register(self,id,pid,tags_bytes='{}',**fields):return self.call('register',id=id,pid=pid,tags_bytes=tags_bytes,**fields)
    def unregister(self,id,pid,creation_filetime,**fields):return self.call('unregister',id=id,pid=pid,creation_filetime=creation_filetime,**fields)
    def get(self,id,**fields):return self.call('get',id=id,**fields)
    def health(self):return self.call('health')
    def close(self):self.channel.close()
