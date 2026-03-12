import os
import time
import ipaddress
import hashlib
import asyncio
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
        self.redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
        self.window_size = int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60"))
        self.max_requests = int(os.environ.get("RATE_LIMIT_MAX_REQUESTS", "100"))
        
        # Configure trusted proxies with IP normalization
        trusted_proxies_raw = os.environ.get("TRUSTED_PROXIES", "127.0.0.1")
        self.trusted_proxies = set()
        for ip_str in trusted_proxies_raw.split(","):
            try:
                normalized_ip = ipaddress.ip_address(ip_str.strip())
                self.trusted_proxies.add(normalized_ip)
            except ValueError:
                continue

        # Implement allowlist for health checks and internal monitoring
        exempt_paths_raw = os.environ.get("RATE_LIMIT_EXEMPT_PATHS", "/health,/metrics,/healthz")
        self.exempt_paths = {path.strip() for path in exempt_paths_raw.split(",")}
        
        # Circuit breaker to prevent DoS via Redis blocking
        self._redis_unhealthy_until = 0
        self._circuit_breaker_duration = int(os.environ.get("RATE_LIMIT_CB_SECONDS", "30"))
        
        self.redis_client = redis.from_url(
            self.redis_url, 
            decode_responses=True,
            socket_timeout=float(os.environ.get("REDIS_TIMEOUT", "0.5")),
            socket_connect_timeout=float(os.environ.get("REDIS_CONNECT_TIMEOUT", "0.5"))
        )
        
        # Lua script returns {is_limited, remaining, reset_delta}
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
            return {0, limit - (current_count + 1), window}
        else
            return {1, 0, window}
        end
        """
        self._script_hash = None

    async def dispatch(self, request: Request, call_next) -> Response:
        """
        FastAPI middleware dispatch method with bypass and rate limit check.
        """
        if request.url.path in self.exempt_paths:
            return await call_next(request)

        identifier = self._get_client_identifier(request)
        is_limited, remaining, reset_delta = await self._check_rate_limit(identifier)
        
        if is_limited:
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests. Please try again later."},
                headers={
                    "Retry-After": str(reset_delta),
                    "X-RateLimit-Limit": str(self.max_requests),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(time.time() + reset_delta))
                }
            )
        
        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(self.max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Reset"] = str(int(time.time() + reset_delta))
        return response

    def _get_client_identifier(self, request: Request) -> str:
        """
        Extracts the client identifier by combining normalized IP and API Key hash.
        Always incorporates IP to prevent bypass via key rotation.
        """
        remote_ip_str = request.client.host if request.client else "127.0.0.1"
        try:
            client_ip = ipaddress.ip_address(remote_ip_str)
        except ValueError:
            client_ip = ipaddress.ip_address("127.0.0.1")

        xfwd = request.headers.get("X-Forwarded-For")
        if xfwd and client_ip in self.trusted_proxies:
            proxies = [ip.strip() for ip in xfwd.split(",")]
            for ip_str in reversed(proxies):
                try:
                    parsed_ip = ipaddress.ip_address(ip_str)
                    if parsed_ip not in self.trusted_proxies:
                        client_ip = parsed_ip
                        break
                except ValueError:
                    continue

        api_key = request.headers.get("X-API-KEY", "unauthenticated")
        # Deterministic hashing of the key to use in the Redis identifier
        key_hash = hashlib.sha256(api_key[:256].encode('utf-8')).hexdigest()
        
        return f"ratelimit:v2:{client_ip}:{key_hash}"

    async def _check_rate_limit(self, identifier: str) -> tuple:
        """
        Checks rate limit status with fail-closed circuit breaker.
        Returns (is_limited, remaining, reset_delta).
        """
        now = time.time()
        
        # Fail closed if circuit breaker is active to protect backend
        if now < self._redis_unhealthy_until:
            return True, 0, int(self._redis_unhealthy_until - now)

        attempts = 0
        max_retries = 2

        while attempts < max_retries:
            try:
                if not self._script_hash:
                    self._script_hash = await self.redis_client.script_load(self._lua_script)

                # Lua returns {is_limited, remaining, reset_delta}
                result = await self.redis_client.evalsha(
                    self._script_hash, 
                    1, 
                    identifier, 
                    now, 
                    self.window_size, 
                    self.max_requests
                )
                return result[0] == 1, result[1], result[2]

            except redis.exceptions.NoScriptError:
                self._script_hash = None
                attempts += 1
                continue
            except (redis.exceptions.RedisError, asyncio.TimeoutError, Exception):
                # Trigger circuit breaker and fail closed to prevent DoS on backend
                self._redis_unhealthy_until = time.time() + self._circuit_breaker_duration
                return True, 0, self._circuit_breaker_duration
        
        return True, 0, self.window_size

def setup_rate_limiter(app):
    """Factory function to attach rate limiter middleware to FastAPI app."""
    # Ensure production environments do not run in debug mode
    debug_mode = os.environ.get("APP_DEBUG", "False").lower() == "true"
    if debug_mode:
        # Development specific settings could go here
        pass
        
    app.add_middleware(RateLimiter)
    return app