"""Fail-closed read-only HTTPS adapter with signed RootKey approval and audit."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, ProxyHandler, HTTPSHandler, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import base64, hashlib, json, time

class AdapterDenied(ValueError): pass

@dataclass(frozen=True)
class RootKeyApproval:
    principal: str
    hostname: str
    method: str
    expires_at: str
    max_requests: int
    max_response_bytes: int
    max_total_seconds: float
    signature_b64: str
    def payload(self):
        fields = {k:getattr(self,k) for k in ("principal","hostname","method","expires_at","max_requests","max_response_bytes","max_total_seconds")}
        return json.dumps(fields,sort_keys=True,separators=(",",":")).encode()

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args): return None

class ReadOnlyHTTPAdapter:
    def __init__(self, *, allowlist, approval, rootkey_public_key, audit_signer, timeout=8.0):
        if not allowlist or any(not isinstance(h,str) or h!=h.lower() or h.endswith(".") for h in allowlist):
            raise AdapterDenied("canonical exact hostname allowlist required")
        self.allowlist=frozenset(allowlist)
        try:
            Ed25519PublicKey.from_public_bytes(rootkey_public_key).verify(
                base64.b64decode(approval.signature_b64,validate=True), approval.payload())
        except Exception as exc: raise AdapterDenied("invalid RootKey approval signature") from exc
        if approval.principal!="Adiguna.Sopyan.RootKey" or approval.method!="GET":
            raise AdapterDenied("RootKey identity or GET-only policy rejected")
        if approval.hostname not in self.allowlist: raise AdapterDenied("approved host not allowlisted")
        expiry=datetime.fromisoformat(approval.expires_at)
        if expiry.tzinfo is None or datetime.now(timezone.utc)>=expiry: raise AdapterDenied("approval expired")
        if not 1<=approval.max_requests<=10: raise AdapterDenied("request budget invalid")
        if not 1<=approval.max_response_bytes<=262144: raise AdapterDenied("response budget invalid")
        if not .1<=approval.max_total_seconds<=30: raise AdapterDenied("time budget invalid")
        if not callable(audit_signer): raise AdapterDenied("RootKey audit signer missing")
        self.approval=approval; self.signer=audit_signer
        self.timeout=min(float(timeout),10.0); self.remaining=approval.max_requests
        self.started=time.monotonic(); self.audit=[]
    def _audit(self,event):
        raw=json.dumps(event,sort_keys=True,separators=(",",":")).encode()
        sig=self.signer(raw)
        if not isinstance(sig,bytes) or len(sig)!=64: raise AdapterDenied("invalid Ed25519 audit signature")
        self.audit.append({"event":event,"sha256":hashlib.sha256(raw).hexdigest(),"signature_b64":base64.b64encode(sig).decode()})
    def get(self,url):
        if self.remaining<=0: raise AdapterDenied("request count exhausted")
        remaining=self.approval.max_total_seconds-(time.monotonic()-self.started)
        if remaining<=0: raise AdapterDenied("campaign time budget exhausted")
        p=urlsplit(url)
        if p.scheme!="https" or p.hostname!=self.approval.hostname or p.hostname not in self.allowlist or p.username is not None or p.password is not None or p.port not in (None,443) or p.fragment or p.hostname.endswith("."):
            raise AdapterDenied("URL outside exact HTTPS scope")
        self.remaining-=1
        req=Request(url,method="GET",headers={"User-Agent":"SUNRISE-ReadOnly/1.0","Accept":"text/html,application/json"})
        opener=build_opener(ProxyHandler({}),_NoRedirect(),HTTPSHandler())
        start=time.monotonic()
        try:
            with opener.open(req,timeout=min(self.timeout,remaining)) as resp:
                status=resp.status; headers={k.lower():v for k,v in resp.headers.items()}
                body=resp.read(self.approval.max_response_bytes+1)
        except HTTPError as exc:
            status=exc.code; headers={k.lower():v for k,v in exc.headers.items()}; body=exc.read(self.approval.max_response_bytes+1)
        except (URLError,TimeoutError,OSError) as exc:
            self._audit({"kind":"http_error","host":p.hostname,"error":type(exc).__name__})
            raise AdapterDenied("HTTPS request failed") from exc
        elapsed=time.monotonic()-start
        if time.monotonic()-self.started>self.approval.max_total_seconds: raise AdapterDenied("campaign time budget exceeded")
        if len(body)>self.approval.max_response_bytes: raise AdapterDenied("response size exceeded")
        digest=hashlib.sha256(body).hexdigest()
        self._audit({"kind":"http_get","url":url,"status":status,"bytes":len(body),"body_sha256":digest,"elapsed":round(elapsed,6)})
        return {"status":status,"bytes":len(body),"body_sha256":digest,"headers":headers,"elapsed":elapsed}
