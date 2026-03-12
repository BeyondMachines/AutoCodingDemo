import os
import time
import ipaddress
import hashlib
import redis.asyncio as redis
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

class RateLimiter(BaseHTTPMiddleware):
    """
    Centralized Rate Limiting Middleware for FastAPI using Redis Sliding Window.
    Provides protection against brute force and DoS by tracking client identifiers.
    """

    def __init__(self, app):
        super().__init__(app)
        self.redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        self.window_size = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
        self.max_requests = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "100"))
        
        # Configure trusted proxies from environment to prevent IP spoofing
        trusted_proxies_raw = os.getenv("TRUSTED_PROXIES", "127.0.0.1")
        self.trusted_proxies = {ip.strip() for ip in trusted_proxies_raw.split(",")}
        
        self.redis_client = redis.from_url(
            self.redis_url, 
            decode_responses=True,
            socket_timeout=2
        )
        
        # LUA script for atomic sliding window rate limiting
        self._lua_script = """
        local key = KEYS[1]
        local now = tonumber(ARGV[1])
        local window = tonumber(ARGV[2])
        local limit = tonumber(ARGV[3])
        local clear_before = now - window
        
        redis.call('ZREMRANGEBYSCORE', key, 0, clear_before)
        local current_count = redis.call('ZCARD', key)
        
        if current_count < limit then
            redis.call('ZADD', key, now, now)
            redis.call('EXPIRE', key, window)
            return 0
        else
            return 1
        end
        """
        self._script_hash = None

    async def dispatch(self, request: Request, call_next) -> Response:
        """
        FastAPI middleware dispatch method to handle rate limiting.
        """
        if not self._script_hash:
            try:
                self._script_hash = await self.redis_client.script_load(self._lua_script)
            except Exception:
                # Fail open to maintain availability if Redis is unreachable
                return await call_next(request)

        identifier = self._get_client_identifier(request)
        
        if await self._is_rate_limited(identifier):
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests. Please try again later."}
            )
        
        return await call_next(request)

    def _get_client_identifier(self, request: Request) -> str:
        """
        Extracts the client identifier deterministically. 
        Priority: API Key > X-Forwarded-For (if from trusted proxy) > Remote Address.
        """
        api_key = request.headers.get("X-API-KEY")
        if api_key:
            # Use deterministic SHA-256 hash instead of non-deterministic hash()
            # Slice input to prevent long-string attacks
            key_hash = hashlib.sha256(api_key[:128].encode('utf-8')).hexdigest()
            return f"ratelimit:key:{key_hash}"

        # Handle proxy headers securely: only trust X-Forwarded-For if request comes from a trusted proxy
        client_ip = request.client.host if request.client else "127.0.0.1"
        xfwd = request.headers.get("X-Forwarded-For")
        
        if xfwd and client_ip in self.trusted_proxies:
            # X-Forwarded-For: <client>, <proxy1>, <proxy2>
            # We traverse backwards to find the first IP not in our trusted proxy list
            proxies = [ip.strip() for ip in xfwd.split(",")]
            for ip in reversed(proxies):
                if ip not in self.trusted_proxies:
                    client_ip = ip
                    break
        
        try:
            # Validate IP format to prevent header injection or malformed data
            valid_ip = ipaddress.ip_address(client_ip)
            return f"ratelimit:ip:{valid_ip}"
        except ValueError:
            return "ratelimit:ip:unknown"

    async def _is_rate_limited(self, identifier: str) -> bool:
        """
        Checks if the identifier has exceeded the rate limit using an atomic LUA script.
        """
        try:
            now = time.time()
            # result 1 means limited, 0 means allowed
            result = await self.redis_client.evalsha(
                self._script_hash, 
                1, 
                identifier, 
                now, 
                self.window_size, 
                self.max_requests
            )
            return result == 1
        except redis.exceptions.NoScriptError:
            # Reload script if it was flushed from Redis cache
            self._script_hash = await self.redis_client.script_load(self._lua_script)
            return await self._is_rate_limited(identifier)
        except Exception:
            # Fallback to allow request if Redis fails (fail-open)
            return False

def setup_rate_limiter(app):
    """Factory function to attach rate limiter middleware to FastAPI app."""
    app.add_middleware(RateLimiter)
    return app