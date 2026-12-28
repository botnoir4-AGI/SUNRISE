import base64,unittest
from datetime import datetime,timedelta,timezone
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from sunrise.http_readonly import AdapterDenied,ReadOnlyHTTPAdapter,RootKeyApproval

class Resp:
 status=200
 headers={"Content-Type":"text/plain"}
 def __enter__(self): return self
 def __exit__(self,*a): return False
 def read(self,n): return b"fixture"
class Opener:
 def __init__(self): self.calls=[]
 def open(self,req,timeout): self.calls.append((req,timeout)); return Resp()

class Tests(unittest.TestCase):
 def setUp(self):
  self.key=Ed25519PrivateKey.generate()
  self.pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
  a=RootKeyApproval("Adiguna.Sopyan.RootKey","example.test","GET",(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat(),2,1024,10.0,"")
  self.a=RootKeyApproval(a.principal,a.hostname,a.method,a.expires_at,a.max_requests,a.max_response_bytes,a.max_total_seconds,base64.b64encode(self.key.sign(a.payload())).decode())
  self.client=ReadOnlyHTTPAdapter(allowlist=("example.test",),approval=self.a,rootkey_public_key=self.pub,audit_signer=self.key.sign)
 def test_get_only_and_signed_audit(self):
  op=Opener()
  with patch("sunrise.http_readonly.build_opener",return_value=op): result=self.client.get("https://example.test/")
  req,_=op.calls[0]; self.assertEqual(req.get_method(),"GET")
  self.assertNotIn("Authorization",req.headers); self.assertNotIn("Cookie",req.headers)
  self.assertEqual(result["status"],200)
  record=self.client.audit[0]; raw=__import__("json").dumps(record["event"],sort_keys=True,separators=(",",":")).encode()
  Ed25519PublicKey.from_public_bytes(self.pub).verify(base64.b64decode(record["signature_b64"]),raw)
 def test_exact_host_and_https_only(self):
  for u in ("https://sub.example.test/","https://example.test.evil/","http://example.test/","https://u:p@example.test/","https://example.test:444/"):
   with self.assertRaises(AdapterDenied): self.client.get(u)
 def test_tampered_approval_denied(self):
  bad=RootKeyApproval(self.a.principal,self.a.hostname,"POST",self.a.expires_at,2,1024,10.0,self.a.signature_b64)
  with self.assertRaises(AdapterDenied): ReadOnlyHTTPAdapter(allowlist=("example.test",),approval=bad,rootkey_public_key=self.pub,audit_signer=self.key.sign)
 def test_budget_enforced(self):
  self.client.remaining=0
  with self.assertRaises(AdapterDenied): self.client.get("https://example.test/")
 def test_redirect_is_not_followed(self):
  class Redirect(Resp):
   status=302
   headers={"Location":"https://outside.invalid/"}
  op=Opener(); op.open=lambda req,timeout:(op.calls.append((req,timeout)) or Redirect())
  with patch("sunrise.http_readonly.build_opener",return_value=op): out=self.client.get("https://example.test/")
  self.assertEqual(out["status"],302); self.assertEqual(len(op.calls),1)
if __name__=="__main__": unittest.main()
