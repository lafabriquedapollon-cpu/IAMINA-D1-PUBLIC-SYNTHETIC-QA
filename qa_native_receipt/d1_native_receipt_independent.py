"""Independent verifier for the single synthetic native receipt test.
No credentials, network, database connection, signing key or output receipt.
"""
import base64
import json
import re
import sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

def require(condition):
    if not condition:
        raise ValueError("qualification refused")

def verify(p):
    require(set(p)=={"receipt","signature","spki","expected_prefix","terminal_redeemed",
                     "ticket_proof_id","ticket_issued","ticket_expires"})
    require(p["terminal_redeemed"] is True)
    raw=p["receipt"].encode("ascii")
    fields=json.loads(raw)
    require(type(fields) is list and len(fields)==13)
    canonical=json.dumps(fields,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
    require(raw==canonical and fields[:10]==p["expected_prefix"])
    require(fields[0]=="IAMINA-D1-NATIVE-PROVISION-QUALIFICATION-REDEEMED-V2")
    require(type(fields[1]) is int and type(fields[2]) is int and fields[1]>0 and fields[2]>0)
    require(type(fields[10]) is str and re.fullmatch("[0-9a-f]{64}",fields[10]) is not None)
    require(fields[10]!=p["ticket_proof_id"])
    require(type(fields[11]) is int and type(fields[12]) is int and
            p["ticket_issued"]<=fields[11]<fields[12]==p["ticket_expires"])
    signature=bytes.fromhex(p["signature"])
    require(len(signature)==64)
    key=serialization.load_der_public_key(base64.b64decode(p["spki"],validate=True))
    require(isinstance(key,ec.EllipticCurvePublicKey) and isinstance(key.curve,ec.SECP256R1))
    key.verify(encode_dss_signature(int.from_bytes(signature[:32],"big"),
                                    int.from_bytes(signature[32:],"big")),raw,
               ec.ECDSA(hashes.SHA256()))

if __name__=="__main__":
    try:
        verify(json.loads(sys.stdin.read(65537)))
    except Exception:
        sys.exit(1)
    sys.exit(0)
