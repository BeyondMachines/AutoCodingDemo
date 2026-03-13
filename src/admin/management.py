import os
from functools import wraps
from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required, get_jwt
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

# Configuration from environment variables
DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL environment variable is not set.")

# Initialize database engine with connection pooling
# Debug mode is disabled by default in SQLAlchemy unless explicitly configured
engine = create_engine(DATABASE_URL, pool_pre_ping=True)

admin_management_bp = Blueprint('admin_management', __name__)

def admin_required(f):
    """
    Decorator to ensure the JWT contains the admin claim.
    Relies on flask-jwt-extended and claims being set during login.
    """
    @wraps(f)
    @jwt_required()
    def decorated_function(*args, **kwargs):
        claims = get_jwt()
        if not claims.get("is_admin", False):
            return jsonify({"error": "Access forbidden: Admin privileges required"}), 403
        return f(*args, **kwargs)
    return decorated_function

@admin_management_bp.route('/admin/users', methods=['GET'])
@admin_required
def get_all_users():
    """
    Fetches all users from the database using raw SQL.
    Returns sensitive fields only as necessary for administration.
    """
    # Use explicit column names rather than SELECT * for security and performance
    query = text("SELECT id, username, email, is_admin, created_at FROM users")
    
    try:
        with engine.connect() as connection:
            result = connection.execute(query)
            # Fetching using _mapping for SQLAlchemy 2.0 compatibility
            users = [dict(row._mapping) for row in result]
            
        return jsonify(users), 200
    except SQLAlchemyError:
        # Avoid leaking internal database structure in error messages
        return jsonify({"error": "An internal database error occurred"}), 500

@admin_management_bp.route('/admin/users/<int:user_id>', methods=['DELETE'])
@admin_required
def delete_user(user_id):
    """
    Deletes a specific user by ID using raw SQL.
    Input validation is handled by the URL converter <int:user_id>.
    """
    # Parameterized query to prevent SQL injection
    delete_query = text("DELETE FROM users WHERE id = :id")
    check_query = text("SELECT id FROM users WHERE id = :id")
    
    try:
        with engine.connect() as connection:
            with connection.begin():
                # Verify existence first
                user_exists = connection.execute(check_query, {"id": user_id}).fetchone()
                if not user_exists:
                    return jsonify({"error": "User not found"}), 404
                
                # Execute deletion
                connection.execute(delete_query, {"id": user_id})
                
        return jsonify({"message": f"User {user_id} successfully deleted"}), 200
    except SQLAlchemyError:
        return jsonify({"error": "An internal database error occurred"}), 500

# Error handlers for the blueprint
@admin_management_bp.errorhandler(405)
def method_not_allowed(e):
    return jsonify({"error": "Method not allowed"}), 405

@admin_management_bp.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error"}), 500