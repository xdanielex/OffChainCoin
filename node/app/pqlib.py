import ctypes, os
SIGN_PK, SIGN_SK, SIGN_SIG = 2080, 2048, 3357
KEM_PK, KEM_SK, KEM_CT, KEM_SS = 1088, 1316, 2189, 32
class PQ:
    def __init__(self, path):
        self.lib = ctypes.CDLL(path)
        L=self.lib
        L.oc_pq_sign_keygen.argtypes=[ctypes.c_char_p,ctypes.c_char_p]; L.oc_pq_sign_keygen.restype=ctypes.c_int
        L.oc_pq_sign.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_size_t,ctypes.c_char_p]; L.oc_pq_sign.restype=ctypes.c_int
        L.oc_pq_verify.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_size_t,ctypes.c_char_p]; L.oc_pq_verify.restype=ctypes.c_int
        L.oc_pq_kem_keygen.argtypes=[ctypes.c_char_p,ctypes.c_char_p]; L.oc_pq_kem_keygen.restype=ctypes.c_int
        L.oc_pq_kem_encap.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p]; L.oc_pq_kem_encap.restype=ctypes.c_int
        L.oc_pq_kem_decap.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p]; L.oc_pq_kem_decap.restype=ctypes.c_int
    @staticmethod
    def _buf(n): return ctypes.create_string_buffer(n)
    def sign_keygen(self):
        pk,sk=self._buf(SIGN_PK),self._buf(SIGN_SK)
        assert self.lib.oc_pq_sign_keygen(pk,sk)==0; return pk.raw,sk.raw
    def kem_keygen(self):
        pk,sk=self._buf(KEM_PK),self._buf(KEM_SK)
        assert self.lib.oc_pq_kem_keygen(pk,sk)==0; return pk.raw,sk.raw
    def sign(self,sk,pk,msg:bytes):
        sig=self._buf(SIGN_SIG)
        assert self.lib.oc_pq_sign(sk,pk,msg,len(msg),sig)==0; return sig.raw
    def verify(self,pk,msg:bytes,sig):
        if len(pk)!=SIGN_PK or len(sig)!=SIGN_SIG: return False
        return self.lib.oc_pq_verify(pk,msg,len(msg),sig)==0
    def kem_encap(self,pk):
        ct,ss=self._buf(KEM_CT),self._buf(KEM_SS)
        assert self.lib.oc_pq_kem_encap(pk,ct,ss)==0; return ct.raw,ss.raw
    def kem_decap(self,sk,ct):
        ss=self._buf(KEM_SS)
        assert self.lib.oc_pq_kem_decap(sk,ct,ss)==0; return ss.raw
def load():
    p=os.environ.get("OCC_PQ_LIB","/opt/offchaincoin-pq/lib/liboffchaincoin_pq.so")
    return PQ(p)
