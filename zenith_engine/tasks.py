"""Vault-local safe storage research handlers; inputs are local workspace paths only."""
import hashlib
from pathlib import Path

def _file(path, root):
    p = (root / path).resolve()
    if root.resolve() not in p.parents or p.is_symlink() or not p.is_file():
        raise ValueError("artifact must be a regular file inside the workspace")
    return p

def digest(inputs, root):
    p = _file(inputs.get("path", ""), root)
    h = hashlib.sha256()
    with p.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return {"path": str(p.relative_to(root.resolve())), "size_bytes": p.stat().st_size, "sha256": h.hexdigest()}

def inventory(inputs, root):
    base = _file(inputs.get("path", "."), root) if inputs.get("path") else root.resolve()
    if not base.is_dir():
        raise ValueError("inventory path must be a directory")
    records = []
    for p in sorted(base.rglob("*")):
        if p.is_symlink():
            raise ValueError("symlinks are not accepted")
        if p.is_file():
            if len(records) >= 2000:
                raise ValueError("inventory limit exceeded (2000 files)")
            records.append(digest({"path": str(p.relative_to(root.resolve()))}, root))
    return {"root": str(base.relative_to(root.resolve())) if base != root.resolve() else ".", "files": records, "count": len(records)}

HANDLERS = {"digest": digest, "inventory": inventory}
