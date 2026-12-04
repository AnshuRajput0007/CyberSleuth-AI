"""Small in-process sliding-window rate limiter for auth endpoints.
Limitation: per-process memory, so it resets on restart and is not shared across workers.
Use a shared store (e.g. Redis) or a reverse proxy limiter in a multi-worker deployment."""
import time
from collections import defaultdict, deque
from fastapi import HTTPException, Request

_hits: dict[str, deque] = defaultdict(deque)


def reset() -> None:
    _hits.clear()


def limit(name: str, max_calls: int, per_seconds: int):
    def dep(request: Request):
        key = f"{name}:{request.client.host if request.client else 'unknown'}"
        now, q = time.monotonic(), _hits[key]
        while q and now - q[0] > per_seconds:
            q.popleft()
        if len(q) >= max_calls:
            raise HTTPException(status_code=429, detail="Too many attempts. Try again later.",
                                headers={"Retry-After": str(per_seconds)})
        q.append(now)
    return dep
