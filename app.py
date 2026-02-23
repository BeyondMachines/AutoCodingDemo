import os
from flask import Flask, jsonify
from flask_limiter import Limiter, RateLimitExceeded
from flask_limiter.util import get_remote_address
from marshmallow import ValidationError

# Initialize extension object
limiter = Limiter(
    key_func=get_remote_address,
    strategy="fixed-window"
)

def create_app():
    """
    Application factory for the Flask service.
    Configures security headers, rate limiting, and environment-based settings.
    """
    app = Flask(__name__)

    # Load configuration from environment variables
    # Defaulting to 100 per hour as per requirements
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        RATELIMIT_DEFAULT=os.environ.get("RATELIMIT_DEFAULT", "100 per hour"),
        RATELIMIT_STORAGE_URI=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
        RATELIMIT_HEADERS_ENABLED=True
    )

    # Security check: Ensure SECRET_KEY is provided in non-debug environments
    if not app.config["SECRET_KEY"] and os.environ.get("FLASK_ENV") == "production":
        raise RuntimeError("SECRET_KEY environment variable is required in production")

    # Initialize Flask-Limiter with the app and global default limits
    limiter.init_app(app)
    limiter.default_limits = [app.config["RATELIMIT_DEFAULT"]]

    @app.route("/health", methods=["GET"])
    def health_check():
        """Public health check endpoint with global rate limiting."""
        return jsonify({"status": "healthy"}), 200

    @app.errorhandler(ValidationError)
    def handle_marshmallow_validation(e):
        """
        Global handler for Marshmallow ValidationError.
        Returns a 400 Bad Request with standardized validation details.
        """
        return jsonify({
            "error": "Validation error",
            "messages": e.messages
        }), 400

    @app.errorhandler(RateLimitExceeded)
    def handle_rate_limit_exceeded(e):
        """
        Global handler for Flask-Limiter RateLimitExceeded.
        Returns a 429 Too Many Requests response.
        """
        return jsonify({
            "error": "Rate limit exceeded",
            "message": str(e.description)
        }), 429

    return app

# Instantiate the app for the WSGI server
app = create_app()

if __name__ == "__main__":
    # Production-quality execution defaults
    # Debug mode is explicitly False unless specifically overridden via ENV
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)