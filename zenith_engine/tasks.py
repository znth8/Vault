"""Vault-local safe storage research handlers; local workspace only."""
import hashlib, os
from pathlib import Path

def safe_path(value, root, require_file=False):
    raw=Path(os.path.abspath(root / value))
    base=root.resolve()
    if raw != base and base not in raw.parents: raise ValueError("path escapes workspace")
    for part in (raw,*raw.parents):
        if part.is_symlink(): raise ValueError("symlinks are not accepted")
        if part==base: break
    p=raw.resolve()
    if p!=base and base not in p.parents: raise ValueError("resolved path escapes workspace")
    if require_file and not p.is_file(): raise ValueError("expected a regular file")
    if not require_file and not p.is_dir(): raise ValueError("expected a directory")
    return p

def digest(inputs, root):
    p=safe_path(inputs.get("path",""),root,True); h=hashlib.sha256()
    with p.open("rb") as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b""): h.update(chunk)
    return {"path":str(p.relative_to(root.resolve())),"size_bytes":p.stat().st_size,"sha256":h.hexdigest()}

def inventory(inputs, root):
    base=safe_path(inputs.get("path","."),root); records=[]
    for p in sorted(base.rglob("*")):
        if p.is_symlink(): raise ValueError("symlinks are not accepted")
        if p.is_file():
            if len(records)>=2000: raise ValueError("inventory limit exceeded (2000 files)")
            records.append(digest({"path":str(p.relative_to(root.resolve()))},root))
    return {"root":str(base.relative_to(root.resolve())) if base!=root.resolve() else ".","files":records,"count":len(records)}
HANDLERS={"digest":digest,"inventory":inventory}
