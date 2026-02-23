import jwt
import datetime
from flask import Flask, request, jsonify

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-production-secret-key'

# Mock user database for demonstration
USERS = {
    "admin": {"password": "password123", "user_id": "user-123"}
}

@app.route('/login', methods=['POST'])
def login():
    """
    Authenticates a user and returns a JWT token.
    """
    auth_data = request.get_json()

    if not auth_data or not auth_data.get('username') or not auth_data.get('password'):
        return jsonify({"message": "Missing username or password"}), 400

    username = auth_data.get('username')
    password = auth_data.get('password')

    user = USERS.get(username)

    if user and user['password'] == password:
        # Create token payload
        payload = {
            'user_id': user['user_id'],
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24),
            'iat': datetime.datetime.utcnow()
        }

        # Generate signed token
        token = jwt.encode(
            payload, 
            app.config['SECRET_KEY'], 
            algorithm='HS256'
        )

        return jsonify({
            'token': token
        }), 200

    return jsonify({"message": "Invalid credentials"}), 401

if __name__ == '__main__':
    app.run(debug=True)