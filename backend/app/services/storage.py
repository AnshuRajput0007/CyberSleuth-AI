"""Private evidence storage. Files are stored under random server-side names and never executed."""
import hashlib
import json
import re
import uuid
from pathlib import Path
from app.config import get_settings

ALLOWED = {".csv": "text/csv", ".txt": "text/plain", ".pdf": "application/pdf",
           ".json": "application/json", ".log": "text/plain", ".png": "image/png",
           ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}
TEXT_EXT = {".csv", ".txt", ".json", ".log"}
MAGIC = {".png": b"\x89PNG\r\n\x1a\n", ".pdf": b"%PDF-", ".jpg": b"\xff\xd8\xff", ".jpeg": b"\xff\xd8\xff"}
_KEY_RE = re.compile(r"^[0-9a-f]{32}\.bin$")
CHUNK = 1024 * 1024


class UploadError(Exception):
    def __init__(self, status: int, detail: str):
        self.status, self.detail = status, detail


def safe_display_name(name: str) -> str:
    base = Path((name or "").replace("\\", "/")).name
    base = re.sub(r"[^A-Za-z0-9._ -]", "_", base).strip(". ")
    return (base or "evidence")[:150]


def resolve_path(storage_key: str) -> Path:
    """Path-traversal safe: only keys of the form <32 hex>.bin inside the upload dir."""
    if not _KEY_RE.match(storage_key):
        raise ValueError("invalid storage key")
    root = get_settings().upload_path
    p = (root / storage_key).resolve()
    if p.parent != root:
        raise ValueError("path escapes storage root")
    return p


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def save_upload(fileobj, filename: str) -> tuple[str, int, str, str]:
    """Validate + stream to disk while hashing. Returns (storage_key, size, sha256, ext)."""
    s = get_settings()
    ext = Path(filename or "").suffix.lower()
    if ext not in ALLOWED:
        raise UploadError(415, f"File type not allowed. Allowed: {', '.join(sorted(ALLOWED))}")
    max_bytes = s.max_upload_mb * 1024 * 1024
    key = f"{uuid.uuid4().hex}.bin"
    path = resolve_path(key)
    h, size, first = hashlib.sha256(), 0, True
    try:
        with open(path, "wb") as out:
            while chunk := fileobj.read(CHUNK):
                if first:
                    first = False
                    if ext in MAGIC and not chunk.startswith(MAGIC[ext]):
                        raise UploadError(400, "File content does not match its extension")
                    if ext in TEXT_EXT and b"\x00" in chunk:
                        raise UploadError(400, "Binary content in a text evidence file")
                size += len(chunk)
                if size > max_bytes:
                    raise UploadError(413, f"File exceeds {s.max_upload_mb} MB limit")
                h.update(chunk)
                out.write(chunk)
        if size == 0:
            raise UploadError(400, "Empty file")
        if ext == ".json":
            try:
                json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                raise UploadError(400, "Invalid JSON file")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return key, size, h.hexdigest(), ext
