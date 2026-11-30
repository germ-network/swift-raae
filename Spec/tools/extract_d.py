import re,sys,json
sys.path.insert(0,sys.argv[1])
from kdfcheck import kdf
src,outdir=sys.argv[2],sys.argv[3]
raw=open(src).read()
raw=re.sub(r'\n\n?Sullivan [^\n]*\n\x0c?\n?Internet-Draft[^\n]*\n','\n',raw)
lines=[l for l in raw.split('\n')]
def block(title_re,end_re):
    a=next(i for i,l in enumerate(lines) if re.match(title_re,l))
    b=next(i for i in range(a+1,len(lines)) if re.match(end_re,lines[i]))
    return lines[a:b]
FIELD=re.compile(r'^\s+([a-z_0-9]+)\s*\(\s*(\d+) octets\):\s*(\(empty\)|\(derived.*\))?\s*([0-9a-f]*)\s*$')
HEX=re.compile(r'^\s+([0-9a-f]+)\s*$')
def parse(bl):
    out={'_params':{}};ctx=out;cur=None;need=0
    for l in bl:
        m=re.match(r'^\s+(aead_id|kdf_id|segment_max|epoch_length|nonce_mode|snap_id)\s+(\S+)',l)
        if m and 'octets' not in l: out['_params'][m.group(1)]=m.group(2); continue
        m=re.match(r'^\s+Segment (\d+) \(is_final=(\d)\):',l)
        if m: ctx={'index':int(m.group(1)),'is_final':int(m.group(2))}; out.setdefault('segments',[]).append(ctx); cur=None; continue
        if re.match(r'^\s+Rewrite of segment 0:',l): ctx={}; out['rewrite_segment_0']=ctx; cur=None; continue
        if re.match(r'^\s+(accumulator|snap_acc)\s',l) and ctx is not out and 'new' not in l and 'rewrite_segment_0' not in out: ctx=out
        if re.match(r'^\s+KDF trace',l): break
        m=FIELD.match(l)
        if m:
            name,n,_,h=m.groups(); cur=name; need=int(n)*2; ctx[name]=h; continue
        m=HEX.match(l)
        if m and cur and len(ctx[cur])<need: ctx[cur]+=m.group(1); continue
    return out
def b(h): return bytes.fromhex(h)
def check(c,msg):
    if not c: raise SystemExit("MISMATCH "+msg)
blocks={
 'D1':(r'^D\.1\.  ',r'^D\.2\.  ','SEAL-RW-v1'),
 'D5':(r'^D\.5\.  ',r'^D\.6\.  ','SEAL-RW-v1'),
 'D9':(r'^D\.9\.  ',r'^D\.10\. ','SEAL-RW-v1'),
 'D16':(r'^D\.16\.1\.',r'^D\.17\.  ','SEAL-RW-v1'),
 'D17':(r'^D\.17\.1\.',r'^D\.18\.  ','SEAL-RW-v1'),
 'D23':(r'^D\.23\.  ',r'^Appendix E\.','SEAL-RO-v1'),
}
cek=b'\xaa'*32
for name,(t,e,pid) in blocks.items():
    v=parse(block(t,e)); pid=pid.encode()
    pi_keys=['aead_id','segment_max_be','kdf_id','snap_id','segment_commitment','nonce_mode','epoch_length_u8','salt']
    pi=[b(v[k]) for k in pi_keys]
    L=lambda k: len(b(v[k]))
    check(kdf(pid,b'commit',[cek],pi+[b''],32).hex()==v['commitment'],name+' commitment')
    pk=kdf(pid,b'payload_key',[cek],pi,32); check(pk.hex()==v['payload_key'],name+' payload_key')
    sk=None
    if 'snap_key' in v: sk=kdf(pid,b'snap_key',[cek],pi,32); check(sk.hex()==v['snap_key'],name+' snap_key')
    if 'nonce_base' in v: check(kdf(pid,b'nonce_base',[cek],pi,12).hex()==v['nonce_base'],name+' nonce_base')
    r=pi[6][0]; acc=bytes(32)
    for s in v['segments']:
        ek=kdf(pid,b'epoch_key',[pk],[(s['index']>>r).to_bytes(8,'big')],32)
        check(ek.hex()==s['epoch_key']==s['segment_key'],name+' epoch_key')
        if 'nonce_base' in v:
            nb=b(v['nonce_base']); ctr=((s['index']<<1)|s['is_final']).to_bytes(8,'big')
            check((nb[:4]+bytes(x^y for x,y in zip(nb[4:],ctr))).hex()==s['nonce'],name+' derived nonce')
        if sk:
            c=kdf(pid,b'acc_contrib',[sk],[s['index'].to_bytes(8,'big'),b(s['tag'])],32); check(c.hex()==s['contrib'],name+' contrib')
            acc=bytes(x^y for x,y in zip(acc,c))
    snap=None
    if sk:
        n=len(v['segments']).to_bytes(8,'big')
        check(acc.hex()==v['accumulator'],name+' accumulator')
        sa=kdf(pid,b'snap_acc',[sk],[n,acc],32); check(sa.hex()==v['snap_acc'],name+' snap_acc')
        mask=kdf(pid,b'acc_mask',[sk],[n,sa],32)
        snap={'accumulator_hex':acc.hex(),'snap_acc_hex':sa.hex(),'wrapped_acc_hex':bytes(x^y for x,y in zip(acc,mask)).hex()}
    rw=None
    if 'rewrite_segment_0' in v:
        w=v['rewrite_segment_0']; n=len(v['segments']).to_bytes(8,'big')
        nc=kdf(pid,b'acc_contrib',[sk],[(0).to_bytes(8,'big'),b(w['new_tag'])],32); check(nc.hex()==w['new_contrib'],name+' new_contrib')
        check(w['old_contrib']==v['segments'][0]['contrib'],name+' old_contrib')
        d=bytes(x^y for x,y in zip(b(w['old_contrib']),nc)); check(d.hex()==w['acc_delta'],name+' delta')
        na=bytes(x^y for x,y in zip(acc,d)); check(na.hex()==w['new_accumulator'],name+' new_acc')
        nsa=kdf(pid,b'snap_acc',[sk],[n,na],32); check(nsa.hex()==w['new_snap_acc'],name+' new_snap_acc')
        nm=kdf(pid,b'acc_mask',[sk],[n,nsa],32)
        rw={'is_final':0,'new_plaintext_hex':w['new_plaintext'],'new_nonce_hex':w['new_nonce'],'new_ciphertext_hex':w['new_ciphertext'],'new_tag_hex':w['new_tag'],
            'new_contrib_hex':w['new_contrib'],'acc_delta_hex':w['acc_delta'],'new_accumulator_hex':w['new_accumulator'],'new_snap_acc_hex':w['new_snap_acc'],
            'new_wrapped_acc_hex':bytes(x^y for x,y in zip(na,nm)).hex()}
    p=v['_params']
    j={'name':f"{name[0]}.{name[1:]}"+('.1' if name in('D16','D17') else '')+' '+re.sub(r'\s+',' ',block(t,e)[0].split('  ',1)[1]).strip(),
       'source':'draft-sullivan-seal-concrete-01 Appendix '+(name[0]+'.'+name[1:])+('.1' if name in('D16','D17') else '')+'; transcribed from the published text',
       'derived_fields':[],
       'protocol_id':pid.decode(),'cek_hex':cek.hex(),
       'payload_info':{'aead_id':int(v['aead_id'],16),'segment_max':int(v['segment_max_be'],16),'kdf_id':int(v['kdf_id'],16),'snap_id':int(v['snap_id'],16),
                       'segment_commitment':int(v['segment_commitment'],16),'nonce_mode':int(v['nonce_mode'],16),'epoch_length':int(v['epoch_length_u8'],16),'salt_hex':v['salt']},
       'schedule':{'commitment_hex':v['commitment'],'payload_key_hex':v['payload_key']}}
    if 'snap_key' in v: j['schedule']['snap_key_hex']=v['snap_key']
    if 'nonce_base' in v: j['schedule']['nonce_base_hex']=v['nonce_base']
    segs=[]
    for s in v['segments']:
        o={'index':s['index'],'is_final':s['is_final'],'nonce_hex':s['nonce'],'segment_key_hex':s['segment_key'],'segment_aad_hex':s['segment_aad'],
           'ciphertext_hex':s['ciphertext'],'tag_hex':s['tag']}
        if 'contrib' in s: o['contrib_hex']=s['contrib']
        segs.append(o)
    j['segments']=segs
    if snap: j['snapshot']=snap; j['derived_fields'].append('snapshot.wrapped_acc_hex')
    if rw: j['rewrite_segment_0']=rw; j['derived_fields'].append('rewrite_segment_0.new_wrapped_acc_hex')
    if name=='D23':
        s=v['segments'][0]; j['stored_object_hex']=v['salt']+v['commitment']+s['ciphertext']+s['tag']; j['derived_fields'].append('stored_object_hex')
    json.dump(j,open(f"{outdir}/{name}.json",'w'),indent='\t'); open(f"{outdir}/{name}.json",'a').write('\n')
    print(name,'OK',len(segs),'segments', 'derived:',j['derived_fields'])
