"""Known answers for SEAL-attachment(AES-256-GCM, HKDF-SHA-256).

Appendix D of seal-concrete-01 has no end-to-end vector for this instantiation, so this
computes whole objects from the text of raae-04 and seal-concrete-01. Standard library
only, and no code shared with the Swift package. AES-GCM is plain Python, checked against
the published D.9 and D.23 segments before use.

    python3 -I Spec/tools/attachment.py Spec/tools Tests/TestSupport/Vectors <outdir>
"""
import sys,json,hashlib
sys.path.insert(0,sys.argv[1])
from kdfcheck import kdf,enc,lh
vectors,outdir=sys.argv[2],sys.argv[3]
def check(c,msg):
    if not c: raise SystemExit("MISMATCH "+msg)
def u64(x): return x.to_bytes(8,'big')

# --- AES-256 (FIPS 197), encryption only ---
def xtime(a): return ((a<<1)^0x1b)&0xff if a&0x80 else a<<1
def make_sbox():
    # Walk the field with the generator 3 and its inverse, then apply the affine map.
    s=[0]*256; p=q=1
    while True:
        p^=xtime(p)
        for k in (1,2,4): q^=(q<<k)&0xff
        if q&0x80: q^=9
        s[p]=q^(q<<1|q>>7)&0xff^(q<<2|q>>6)&0xff^(q<<3|q>>5)&0xff^(q<<4|q>>4)&0xff^0x63
        if p==1: break
    s[0]=0x63
    return s
S=make_sbox()
# One table folds SubBytes and MixColumns; the other three are its rotations.
T0=[(xtime(s)<<24)|(s<<16)|(s<<8)|(xtime(s)^s) for s in S]
T1,T2,T3=([(t>>k)|((t<<(32-k))&0xffffffff) for t in T0] for k in (8,16,24))
def expand(key):
    w=[int.from_bytes(key[i:i+4],'big') for i in range(0,32,4)]; rcon=1
    sub=lambda x: S[x>>24]<<24|S[x>>16&255]<<16|S[x>>8&255]<<8|S[x&255]
    for i in range(8,60):
        t=w[-1]
        if i%8==0: t=sub((t<<8|t>>24)&0xffffffff)^(rcon<<24); rcon=xtime(rcon)
        elif i%8==4: t=sub(t)
        w.append(w[i-8]^t)
    return w
def aes(w,block):
    a,b,c,d=(int.from_bytes(block[i:i+4],'big')^w[i//4] for i in (0,4,8,12))
    for r in range(4,56,4):
        a,b,c,d=(T0[a>>24]^T1[b>>16&255]^T2[c>>8&255]^T3[d&255]^w[r],
                 T0[b>>24]^T1[c>>16&255]^T2[d>>8&255]^T3[a&255]^w[r+1],
                 T0[c>>24]^T1[d>>16&255]^T2[a>>8&255]^T3[b&255]^w[r+2],
                 T0[d>>24]^T1[a>>16&255]^T2[b>>8&255]^T3[c&255]^w[r+3])
    last=lambda p,q,r,s,k: (S[p>>24]<<24|S[q>>16&255]<<16|S[r>>8&255]<<8|S[s&255])^k
    return b''.join(x.to_bytes(4,'big') for x in (
        last(a,b,c,d,w[56]),last(b,c,d,a,w[57]),last(c,d,a,b,w[58]),last(d,a,b,c,w[59])))

# --- GCM (NIST SP 800-38D), 96-bit nonce, 128-bit tag ---
class GCM:
    def __init__(self,key):
        self.w=expand(key)
        # tables[p][v] is (the octet v at position p of a block) times H.
        h=int.from_bytes(aes(self.w,bytes(16)),'big'); self.tables=[]
        for _ in range(16):
            row=[0]*256
            for bit in (128,64,32,16,8,4,2,1):
                row[bit]=h
                h=(h>>1)^(0xe1<<120 if h&1 else 0)
            for v in range(256): row[v]=row[v&-v]^row[v&(v-1)] if v&(v-1) else row[v]
            self.tables.append(row)
    def ctr(self,nonce,data):
        n=(len(data)+15)//16
        ks=b''.join(aes(self.w,nonce+(2+i).to_bytes(4,'big')) for i in range(n))[:len(data)]
        return (int.from_bytes(ks,'big')^int.from_bytes(data,'big')).to_bytes(len(data),'big')
    def tag(self,nonce,aad,ct):
        pad=lambda x: x+bytes(-len(x)%16)
        data=pad(aad)+pad(ct)+u64(8*len(aad))+u64(8*len(ct)); y=bytes(16); tables=self.tables
        for i in range(0,len(data),16):
            z=0
            for table,p,q in zip(tables,y,data[i:i+16]): z^=table[p^q]
            y=z.to_bytes(16,'big')
        return bytes(p^q for p,q in zip(y,aes(self.w,nonce+b'\0\0\0\1')))
    def seal(self,nonce,aad,pt):
        ct=self.ctr(nonce,pt)
        return ct,self.tag(nonce,aad,ct)

# The plaintexts are those the introduction of Appendix D gives.
PUBLISHED={('D9',0):b'Hello, SEAL!',('D9',1):b'Two segments of SEAL',('D23',0):b'Hello, SEAL!'}
for (name,i),pt in PUBLISHED.items():
    s=json.load(open(f'{vectors}/{name}.json'))['segments'][i]
    key,nonce,aad,ct,tag=(bytes.fromhex(s[k+'_hex']) for k in ('segment_key','nonce','segment_aad','ciphertext','tag'))
    check(GCM(key).seal(nonce,aad,pt)==(ct,tag),f'{name} segment {i}')

# --- SEAL-attachment ---
PID=b'SEAL-RO-v1'; NH,NT,NK,NN=32,16,32,12
def ceildiv(a,b): return -(-a//b)
def header_size(n,r):
    # seal-concrete-01 4.5, snap_id 0x0003, commitment_length = Nh
    return 32+NH+NH+ceildiv(n,2**r)*NH+(NH+NT)*n
def layout(length,smax,r):
    """(segment lengths, padding) in the aligned layout of seal-concrete-01 4.2.

    The draft allows two forms of the leading slot and does not fix the choice. This one
    fills it with the first segment, using the fewest segments such that none is empty (an
    empty plaintext is one empty segment), and zero-pads it to the next boundary where no
    count allows that."""
    for n in range(1,ceildiv(length,smax)+3):
        slot=-header_size(n,r)%smax
        if n==1:
            if length<=slot: return [length],0
            continue
        last=length-slot-(n-2)*smax
        if slot>0 and 0<last<=smax: return [slot]+[smax]*(n-2)+[last],0
    n=ceildiv(length,smax)
    return [smax]*(n-1)+[length-(n-1)*smax],-header_size(n,r)%smax
def seal(cek,salt,g,pt,smax,r):
    lengths,padding=layout(len(pt),smax,r); n=len(lengths)
    # raae-04 4.4.1: aead_id, segment_max, kdf_id, snap_id, segment_commitment, nonce_mode, epoch_length, salt
    pi=[b'\0\2',smax.to_bytes(4,'big'),b'\0\1',b'\0\3',b'\1',b'\1',bytes([r]),salt]
    # raae-04 4.5.1
    commitment=kdf(PID,b'commit',[cek],pi+[g],NH)
    payload_key=kdf(PID,b'payload_key',[cek],pi,NK)
    snap_key=kdf(PID,b'snap_key',[cek],pi,NH)
    nonce_base=kdf(PID,b'nonce_base',[cek],pi,NN)
    cts=[];entries=[];leaves=[];at=0;epoch=None
    for i,length in enumerate(lengths):
        if i>>r!=epoch:
            epoch=i>>r; gcm=GCM(kdf(PID,b'epoch_key',[payload_key],[u64(epoch)],NK)) # 4.5.2
        counter=u64(i<<1|(i==n-1))
        nonce=nonce_base[:4]+bytes(x^y for x,y in zip(nonce_base[4:],counter)) # 4.5.3.2
        ct,tag=gcm.seal(nonce,b'',pt[at:at+length]); at+=length # empty A_i: empty AAD, 4.4.2
        cts.append(ct); entries.append(lh(ct)+tag); leaves.append(lh(ct)+tag+counter) # 4.7.2
    check(at==len(pt),'segment lengths do not cover the plaintext')
    # seal-concrete-01 5.3, Table 8
    value=lambda label,count,run: kdf(PID,label,[snap_key],pi+[commitment,u64(count),lh(run)],NH)
    epochs=[leaves[a:a+2**r] for a in range(0,n,2**r)]
    heads=b''.join(value(b'snap_epoch',len(e),enc(*e)) for e in epochs)
    header=salt+commitment+value(b'snap_epoch_root',n,heads)+heads+b''.join(entries)
    check(len(header)==header_size(n,r),'header size')
    return n,header,header+bytes(padding)+b''.join(cts),padding

cek=b'\xaa'*32; salt=bytes(range(32))
cases=[]
for name,length,smax,r,g,shape in [
    ("the row's parameters, two segments",66000,65536,10,b'',(2,0)),
    ("the row's parameters, one segment",1000,65536,10,b'',(1,0)),
    ("the row's parameters, an empty plaintext",0,65536,10,b'',(1,0)),
    ('five segments in three epochs',17000,4096,1,b'attachment context',(5,0)),
    ('a zero-padded leading slot',250000,4096,1,b'',(62,32)),
]:
    n,header,obj,padding=seal(cek,salt,g,bytes(i%251 for i in range(length)),smax,r)
    check((n,padding)==shape,'shape of '+name)
    cases.append({'name':name,'segment_max':smax,'epoch_length':r,'global_associated_data_hex':g.hex(),
                  'plaintext_byte_count':length,'segment_count':n,'padding_byte_count':padding,
                  'header_hex':header.hex(),'object_byte_count':len(obj),'object_sha256_hex':hashlib.sha256(obj).hexdigest()})
j={'name':'SEAL-attachment(AES-256-GCM, HKDF-SHA-256)',
   'source':'computed by Spec/tools/attachment.py; not published in either draft',
   'aead_id':2,'kdf_id':1,'cek_hex':cek.hex(),'salt_hex':salt.hex(),
   'plaintext':'octet i is i mod 251','cases':cases}
with open(f'{outdir}/Attachment.json','w') as f: json.dump(j,f,indent='\t'); f.write('\n')
print('Attachment OK',[c['segment_count'] for c in cases],'segments')
