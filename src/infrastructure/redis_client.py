import os
import logging
from typing import Optional, Any
import redis
from redis.exceptions import ConnectionError, TimeoutError, RedisError

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class RedisClient:
    """
    Production-ready Redis client for rate limit storage.
    Implements connection pooling and graceful error handling.
    """

    _instance: Optional['RedisClient'] = None
    _pool: Optional[redis.ConnectionPool] = None

    def __new__(cls) -> 'RedisClient':
        if cls._instance is None:
            cls._instance = super(RedisClient, cls).__new__(cls)
            cls._instance._initialize_pool()
        return cls._instance

    def _initialize_pool(self) -> None:
        """Initializes the Redis connection pool using environment variables."""
        try:
            host = os.getenv("REDIS_HOST", "localhost")
            port = int(os.getenv("REDIS_PORT", 6379))
            db = int(os.getenv("REDIS_DB", 0))
            password = os.getenv("REDIS_PASSWORD")
            use_ssl = os.getenv("REDIS_SSL", "true").lower() == "true"
            
            # Connection settings
            socket_timeout = int(os.getenv("REDIS_TIMEOUT", 2))
            socket_connect_timeout = int(os.getenv("REDIS_CONNECT_TIMEOUT", 2))
            max_connections = int(os.getenv("REDIS_MAX_CONNECTIONS", 100))

            self._pool = redis.ConnectionPool(
                host=host,
                port=port,
                db=db,
                password=password,
                ssl=use_ssl,
                ssl_cert_reqs="required" if use_ssl else None,
                decode_responses=True,
                socket_timeout=socket_timeout,
                socket_connect_timeout=socket_connect_timeout,
                max_connections=max_connections,
                health_check_interval=30
            )
            logger.info(f"Redis connection pool initialized at {host}:{port}")
        except Exception as e:
            logger.error(f"Failed to initialize Redis connection pool: {str(e)}")
            self._pool = None

    def get_client(self) -> redis.Redis:
        """Returns a Redis client instance from the pool."""
        if self._pool is None:
            raise RedisError("Redis connection pool is not initialized")
        return redis.Redis(connection_pool=self._pool)

    def increment_key(self, key: str, expiry: int) -> Optional[int]:
        """
        Increments a key and sets expiry. 
        Fail-open logic: returns None if Redis is unavailable, 
        allowing the application to decide whether to permit the request.
        """
        if not key or not isinstance(key, str):
            raise ValueError("Invalid key provided for rate limiting")

        try:
            client = self.get_client()
            # Use pipeline for atomic INCR and EXPIRE
            pipe = client.pipeline()
            pipe.incr(key)
            pipe.expire(key, expiry)
            results = pipe.execute()
            return results[0]
        except (ConnectionError, TimeoutError) as e:
            logger.warning(f"Redis connection failure (fail-open): {str(e)}")
            return None
        except RedisError as e:
            logger.error(f"Redis operation error: {str(e)}")
            return None

    def get_value(self, key: str) -> Any:
        """Retrieves a value with error handling."""
        try:
            client = self.get_client()
            return client.get(key)
        except (ConnectionError, TimeoutError, RedisError) as e:
            logger.error(f"Failed to retrieve key {key}: {str(e)}")
            return None

    def is_healthy(self) -> bool:
        """Health check for monitoring purposes."""
        try:
            client = self.get_client()
            return client.ping()
        except Exception:
            return False

# Export a singleton instance
redis_storage = RedisClient()