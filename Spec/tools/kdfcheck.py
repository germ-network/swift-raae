"""Independent HKDF-SHA-256 implementation of the raAE two-step KDF combiner.

Used to cross-check transcribed vectors; shares no code with the Swift package.
Run directly to print the SEAL-simple schedule under draft-02 and -04 encodings.
"""
import hmac,hashlib
def fr(x): assert len(x)<=0xFFFE; return len(x).to_bytes(2,'big')+x
def enc(*xs): return b''.join(fr(x) for x in xs)
def lh(x): return hmac.new(b'raAE-LP-v1',x,hashlib.sha256).digest()
def kdf(pid,label,ikm,info,L):
    prk=hmac.new(pid,enc(pid,label,*ikm),hashlib.sha256).digest()
    ei=enc(pid,label,*info,L.to_bytes(2,'big')); out=b'';t=b'';c=1
    while len(out)<L: t=hmac.new(prk,t+ei+bytes([c]),hashlib.sha256).digest(); out+=t; c+=1
    return out[:L]
if __name__ == "__main__":
    pid=b"SEAL-RO-v1"; cek=b'\xaa'*32; salt=b'\x04'*32
    for name,sc in [("raae-02 (no segment_commitment)",None),("raae-04 (segment_commitment=00)",b'\x00')]:
        pi=[b'\x00\x02',(65536).to_bytes(4,'big'),b'\x00\x01',b'\x00\x00']+([sc] if sc else [])+[b'\x01',bytes([32]),salt]
        print(name)
        print(" commitment ",kdf(pid,b"commit",[cek],pi+[b''],32).hex())
        pk=kdf(pid,b"payload_key",[cek],pi,32); print(" payload_key",pk.hex())
        print(" nonce_base ",kdf(pid,b"nonce_base",[cek],pi,12).hex())
        print(" epoch_key0 ",kdf(pid,b"epoch_key",[pk],[(0).to_bytes(8,'big')],32).hex())
