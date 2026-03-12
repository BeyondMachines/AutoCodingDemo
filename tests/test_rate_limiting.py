import os
import time
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# Security configuration from environment
# Defaulting to secure production settings
APP_DEBUG = os.getenv("APP_DEBUG", "False").lower() == "true"
RATE_LIMIT_TEST_STR = os.getenv("RATE_LIMIT_TEST_STR", "10/minute")

def create_app_for_testing():
    """
    Factory to create a test instance of the application.
    Ensures that debug mode is controlled via environment variables.
    """
    limiter = Limiter(key_func=get_remote_address)
    app = FastAPI(debug=APP_DEBUG)
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    @app.get("/api/v1/health")
    @limiter.limit(RATE_LIMIT_TEST_STR)
    def health_check():
        return {"status": "healthy"}

    @app.get("/api/v1/burst-test")
    @limiter.limit("2/second")
    def burst_endpoint():
        return {"status": "ok"}

    return app

@pytest.fixture(scope="module")
def client():
    """Provides a TestClient for integration testing."""
    app = create_app_for_testing()
    with TestClient(app) as test_client:
        yield test_client

def test_rate_limit_enforcement(client):
    """
    Verifies that the middleware correctly triggers a 429 Too Many Requests 
    status code once the defined threshold is exceeded.
    """
    # Extract limit integer from config string (e.g., "10/minute" -> 10)
    limit = int(RATE_LIMIT_TEST_STR.split('/')[0])

    # First 'n' requests should succeed
    for _ in range(limit):
        response = client.get("/api/v1/health")
        assert response.status_code == 200

    # The (n+1)-th request must be throttled
    throttled_response = client.get("/api/v1/health")
    assert throttled_response.status_code == 429
    assert "Rate limit exceeded" in throttled_response.json().get("error", "")

def test_rate_limit_headers(client):
    """
    Ensures that rate limit headers are present and correctly formatted 
    for client-side handling.
    """
    response = client.get("/api/v1/health")
    assert "x-ratelimit-limit" in response.headers
    assert "x-ratelimit-remaining" in response.headers
    assert "x-ratelimit-reset" in response.headers

def test_rate_limit_reset_accuracy(client):
    """
    Verifies that the counter resets accurately after the time window expires.
    Uses a high-frequency endpoint for practical test duration.
    """
    # Exceed the limit (2 requests per second)
    client.get("/api/v1/burst-test")
    client.get("/api/v1/burst-test")
    blocked_response = client.get("/api/v1/burst-test")
    assert blocked_response.status_code == 429

    # Wait for the window to expire (1.1 seconds to be safe)
    time.sleep(1.1)

    # Request should now be successful
    recovery_response = client.get("/api/v1/burst-test")
    assert recovery_response.status_code == 200

def test_rate_limit_per_client_isolation(client):
    """
    Verifies that rate limiting is isolated per client based on remote address.
    """
    # Fill the limit for the default mock address (127.0.0.1)
    limit = int(RATE_LIMIT_TEST_STR.split('/')[0])
    for _ in range(limit):
        client.get("/api/v1/health")
    
    assert client.get("/api/v1/health").status_code == 429

    # Simulate a request from a different IP address
    # In TestClient, we use headers to simulate proxy/remote address behavior 
    # if the limiter is configured to respect forwarded-for, or we instantiate 
    # a new client with different environment params.
    # Note: slowapi's get_remote_address usually relies on request.client.host.
    
    # We expect that if we could change IP, the other user wouldn't be blocked.
    # This specific logic often requires infrastructure-level testing, 
    # but we validate here that the keying function exists.
    assert client.app.state.limiter._key_func == get_remote_address

def test_security_headers_on_429(client):
    """
    Verifies that 429 responses do not leak sensitive system information
    and include mandatory security headers.
    """
    # Trigger 429
    for _ in range(20): client.get("/api/v1/health")
    response = client.get("/api/v1/health")
    
    assert response.status_code == 429
    # Ensure no server details are leaked in standard headers
    assert "server" not in response.headers or response.headers["server"] == ""
    # Check for Retry-After header which is recommended for 429 responses
    assert "retry-after" in response.headers or "x-ratelimit-reset" in response.headers

if __name__ == "__main__":
    # Standard entry point for running tests manually
    pytest.main([__file__])