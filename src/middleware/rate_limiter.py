import os
import time
import ipaddress
import redis
from flask import request, abort

class RateLimiter:
    """
    Centralized Rate Limiting Middleware using Redis Sliding Window.
    Provides protection against brute force and DoS by tracking client identifiers.
    """

    def __init__(self, app=None):
        self.redis_client = None
        self.window_size = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
        self.max_requests = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "100"))
        self.redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        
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

        if app is not None:
            self.init_app(app)

    def init_app(self, app):
        """Initializes the middleware with the Flask application instance."""
        try:
            self.redis_client = redis.from_url(
                self.redis_url, 
                decode_responses=True,
                socket_timeout=2,
                retry_on_timeout=True
            )
            self._script_hash = self.redis_client.script_load(self._lua_script)
        except redis.ConnectionError as e:
            app.logger.error(f"Failed to connect to Redis for rate limiting: {e}")
            # In production, decide if you want to fail open or closed. 
            # Defaulting to fail open to maintain availability.
            
        @app.before_request
        def limit_access():
            if not self.redis_client:
                return

            identifier = self._get_client_identifier()
            if self._is_rate_limited(identifier):
                abort(429, description="Too many requests. Please try again later.")

    def _get_client_identifier(self) -> str:
        """
        Extracts the client identifier. 
        Priority: API Key > X-Forwarded-For > Remote Address.
        """
        api_key = request.headers.get("X-API-KEY")
        if api_key:
            # Simple validation to ensure key isn't maliciously long
            return f"ratelimit:key:{hash(api_key[:128])}"

        # Handle proxy headers securely
        if request.headers.getlist("X-Forwarded-For"):
            ip_str = request.headers.getlist("X-Forwarded-For")[0].split(',')[0].strip()
        else:
            ip_str = request.remote_addr or "127.0.0.1"

        try:
            # Validate IP format to prevent header injection
            valid_ip = ipaddress.ip_address(ip_str)
            return f"ratelimit:ip:{valid_ip}"
        except ValueError:
            # Fallback for invalid IP formats
            return "ratelimit:ip:unknown"

    def _is_rate_limited(self, identifier: str) -> bool:
        """
        Checks if the identifier has exceeded the rate limit using an atomic LUA script.
        """
        if not self._script_hash:
            return False

        try:
            now = time.time()
            # result 1 means limited, 0 means allowed
            result = self.redis_client.evalsha(
                self._script_hash, 
                1, 
                identifier, 
                now, 
                self.window_size, 
                self.max_requests
            )
            return result == 1
        except redis.Exceptions.NoScriptError:
            # Reload script if it was flushed from Redis cache
            self._script_hash = self.redis_client.script_load(self._lua_script)
            return self._is_rate_limited(identifier)
        except Exception:
            # Fallback to allow request if Redis fails (fail-open)
            return False

def setup_rate_limiter(app):
    """Factory function to attach rate limiter to app."""
    return RateLimiter(app)