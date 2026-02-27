from flask import Blueprint, request, jsonify, g
from src.extensions import db
from src.middleware.auth import login_required

profile_bp = Blueprint('profile', __name__)

@profile_bp.route('/profile', methods=['GET'])
@login_required
def get_profile():
    """
    Retrieves the authenticated user's profile details.
    """
    user = g.user
    return jsonify({
        "id": user.id,
        "username": user.username,
        "display_name": getattr(user, 'display_name', user.username),
        "bio": user.bio or ""
    }), 200

@profile_bp.route('/profile', methods=['PUT'])
@login_required
def update_profile():
    """
    Updates the authenticated user's profile. 
    Users can only update their own profile as the user context is derived from the session/token.
    Bio is stored as raw Markdown.
    """
    data = request.get_json()
    if not data:
        return jsonify({"error": "Request body must be valid JSON"}), 400

    user = g.user

    # Validate and update bio (Raw Markdown)
    if 'bio' in data:
        bio = data.get('bio')
        if not isinstance(bio, str):
            return jsonify({"error": "Bio must be a string"}), 400
        
        # Enforce reasonable length limit for security and storage
        if len(bio) > 10000:
            return jsonify({"error": "Bio exceeds maximum length of 10,000 characters"}), 400
        
        user.bio = bio

    # Validate and update display name
    if 'display_name' in data:
        display_name = data.get('display_name')
        if not isinstance(display_name, str):
            return jsonify({"error": "Display name must be a string"}), 400
        
        display_name = display_name.strip()
        if len(display_name) > 100:
            return jsonify({"error": "Display name exceeds maximum length of 100 characters"}), 400
        
        if len(display_name) > 0:
            user.display_name = display_name

    try:
        db.session.add(user)
        db.session.commit()
    except Exception:
        db.session.rollback()
        # Log error here in a production environment
        return jsonify({"error": "An error occurred while updating the profile"}), 500

    return jsonify({
        "message": "Profile updated successfully",
        "profile": {
            "username": user.username,
            "display_name": getattr(user, 'display_name', user.username),
            "bio": user.bio
        }
    }), 200