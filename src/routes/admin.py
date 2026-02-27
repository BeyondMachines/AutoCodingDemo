import os
from flask import Blueprint, jsonify, request, abort
from src.models.document import Document
from src.models.user import User
from src.database import db
from src.middleware.auth import admin_required

# Configuration loaded from environment
API_VERSION = os.getenv("API_VERSION", "v1")
DEBUG_MODE = os.getenv("FLASK_DEBUG", "False").lower() == "true"

admin_bp = Blueprint('admin', __name__)

@admin_bp.route('/admin/documents', methods=['GET'])
@admin_required
def get_all_documents():
    """
    Admin-only endpoint to retrieve a comprehensive list of all documents 
    uploaded by every user in the system.
    
    Returns:
        JSON: List of documents with nested owner metadata.
    """
    try:
        # Join Document and User tables to retrieve owner metadata in a single query
        # This prevents N+1 query issues in production
        query_results = (
            db.session.query(Document, User)
            .join(User, Document.user_id == User.id)
            .order_by(Document.created_at.desc())
            .all()
        )

        documents_data = []
        for document, owner in query_results:
            # Validate document state before serialization
            if not document.id or not owner.id:
                continue

            documents_data.append({
                "document_metadata": {
                    "id": str(document.id),
                    "filename": document.filename,
                    "extension": document.extension,
                    "size_bytes": document.size_bytes,
                    "mime_type": document.mime_type,
                    "created_at": document.created_at.isoformat() if document.created_at else None,
                    "checksum": document.sha256_hash,
                    "storage_path": document.file_path
                },
                "owner": {
                    "user_id": str(owner.id),
                    "username": owner.username,
                    "email": owner.email,
                    "role": owner.role,
                    "is_active": owner.is_active
                }
            })

        return jsonify({
            "status": "success",
            "count": len(documents_data),
            "documents": documents_data
        }), 200

    except Exception as e:
        # Production error handling: log the detailed error, return generic message
        # In a real scenario, use: current_app.logger.error(f"Admin retrieval error: {e}")
        return jsonify({
            "status": "error",
            "message": "Internal server error occurred during document retrieval."
        }), 500

# Ensure debug mode is disabled by default if this file is executed directly
if __name__ == "__main__":
    if DEBUG_MODE:
        print("Warning: Running in DEBUG mode.")
    else:
        print("Production configuration active.")