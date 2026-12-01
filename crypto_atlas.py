#!/usr/bin/env python3
"""Inventory public cryptographic assets without outputting private-key material."""
from __future__ import annotations
import argparse, hashlib, json, re, shutil, subprocess
from datetime import datetime, timezone
from pathlib import Path

CERT_EXT={".pem",".crt",".cer",".der"}
SSH_EXT={".pub"}
PRIVATE_EXT={".key"}
SKIP={".git","node_modules",".venv","venv","dist","build","__pycache__"}
PRIVATE_MARKERS=(b"PRIVATE KEY",)

def run(args, data=None):
    try:
        p=subprocess.run(args,input=data,capture_output=True,text=True,timeout=15)
        return p.stdout if p.returncode==0 else None
    except (OSError,subprocess.TimeoutExpired): return None

def parse_fields(text):
    result={}
    for line in text.splitlines():
        if "=" in line:
            k,v=line.split("=",1);result[k.strip().lower()]=v.strip()
        elif ":" in line:
            k,v=line.split(":",1);result[k.strip().lower()]=v.strip()
    return result

def is_private(path):
    try:
        with path.open("rb") as f: head=f.read(4096)
        return any(marker in head for marker in PRIVATE_MARKERS)
    except OSError:return True

def cert_record(path, openssl):
    args=[openssl,"x509","-in",str(path),"-noout","-subject","-issuer","-serial","-enddate","-fingerprint","-sha256"]
    out=run(args)
    if out is None and path.suffix.lower()==".der":
        out=run([openssl,"x509","-inform","DER","-in",str(path),"-noout","-subject","-issuer","-serial","-enddate","-fingerprint","-sha256"])
    if out is None:return None
    fields=parse_fields(out)
    expiry=fields.get("notafter","")
    expired=None
    try:
        dt=datetime.strptime(expiry,"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        expired=dt < datetime.now(timezone.utc)
    except ValueError:pass
    pub=run([openssl,"x509","-in",str(path),"-noout","-pubkey"])
    if pub is None and path.suffix.lower()==".der":pub=run([openssl,"x509","-inform","DER","-in",str(path),"-noout","-pubkey"])
    key_info=run([openssl,"pkey","-pubin","-text","-noout"],pub) if pub else None
    bits=None
    if key_info:
        m=re.search(r"Public-Key:\s*\((\d+) bit\)",key_info)
        if m:bits=int(m.group(1))
    fingerprint=fields.get("sha256 fingerprint",fields.get("fingerprint",""))
    return {"path":str(path),"type":"certificate","subject":fields.get("subject"),"issuer":fields.get("issuer"),"serial":fields.get("serial"),"notAfter":expiry,"expired":expired,"sha256Fingerprint":fingerprint,"publicKeyBits":bits}

def key_record(path, openssl):
    if is_private(path):return None
    if path.suffix.lower() in SSH_EXT:
        out=run(["ssh-keygen","-lf",str(path)])
        if not out:return None
        m=re.match(r"(\d+)\s+([0-9a-fA-F:]+)\s+(.*?)(?:\s+\(([^)]+)\))?$",out.strip())
        return {"path":str(path),"type":"ssh-public-key","bits":int(m.group(1)) if m else None,"fingerprint":m.group(2) if m else out.strip(),"algorithm":m.group(4) if m else None}
    out=run([openssl,"pkey","-pubin","-in",str(path),"-text","-noout"])
    if not out:return None
    m=re.search(r"Public-Key:\s*\((\d+) bit\)",out)
    return {"path":str(path),"type":"public-key","bits":int(m.group(1)) if m else None}

def inventory(root):
    openssl=shutil.which("openssl")
    result={"tool":"CRYPTO-ATLAS","root":str(root.resolve()),"opensslAvailable":bool(openssl),"assets":[],"skippedPrivateKeyFiles":0,"warnings":[]}
    if not openssl:result["warnings"].append("OpenSSL was not found; certificate and public-key parsing requires it.")
    for path in root.rglob("*"):
        if not path.is_file() or any(p in SKIP for p in path.parts):continue
        ext=path.suffix.lower()
        if ext not in CERT_EXT|SSH_EXT|PRIVATE_EXT:continue
        if is_private(path) or ext in PRIVATE_EXT:
            result["skippedPrivateKeyFiles"]+=1
            continue
        if ext in CERT_EXT and openssl:
            row=cert_record(path,openssl)
            if row:result["assets"].append(row)
            elif b"PUBLIC KEY" in path.read_bytes()[:4096]:
                row=key_record(path,openssl)
                if row:result["assets"].append(row)
        elif path.suffix.lower() in SSH_EXT:
            row=key_record(path,openssl) if openssl else None
            if row:result["assets"].append(row)
    result["summary"]={"assets":len(result["assets"]),"expiredCertificates":sum(x.get("expired") is True for x in result["assets"]),"skippedPrivateKeyFiles":result["skippedPrivateKeyFiles"]}
    return result

def main():
    ap=argparse.ArgumentParser(description="Inventory local certificates and public keys; private keys are skipped.")
    ap.add_argument("path",nargs="?",default=".",help="Directory to inventory")
    ap.add_argument("--json",action="store_true",help="Output JSON")
    args=ap.parse_args();root=Path(args.path)
    if not root.is_dir():ap.error("path must be a directory")
    report=inventory(root)
    if args.json:print(json.dumps(report,indent=2));return
    print(f"CRYPTO-ATLAS · {report['summary']['assets']} public assets")
    for asset in report["assets"]:
        print(f"\n{asset['type']}: {asset['path']}")
        for k in ("subject","issuer","notAfter","expired","sha256Fingerprint","bits","publicKeyBits","algorithm"):
            if asset.get(k) is not None:print(f"  {k}: {asset[k]}")
    print(f"\nSkipped files that appear to contain private keys: {report['summary']['skippedPrivateKeyFiles']}")
    for w in report["warnings"]:print("Warning:",w)
if __name__=="__main__":main()
