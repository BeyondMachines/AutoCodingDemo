# Project Name

A secure, production-ready application.

## Local Development

Follow these instructions to set up your local development environment.

### Prerequisites

- **Python**: 3.9 or higher
- **Node.js**: 18.x (LTS) or higher
- **Package Managers**: `pip` and `npm`
- **Database**: PostgreSQL (or your preferred compatible engine)

### 1. Clone the Repository

```bash
git clone https://github.com/your-org/your-repo.git
cd your-repo
```

### 2. Environment Configuration

The application relies on environment variables for configuration. Never hardcode secrets, API keys, or credentials in the source code or documentation.

1. Copy the example configuration file:
   ```bash
   cp .env.example .env
   ```
2. Edit `.env` and provide values for the following keys:
   - `DATABASE_URL`: Your local database connection string (e.g., `postgresql://user:password@localhost:5432/dbname`).
   - `SECRET_KEY`: A strong, random string for session signing. Use a tool like `openssl rand -hex 32` to generate one.
   - `SIDEKIQ_SECRET`: A secure, rotated secret key for background job processing.
   - `GENERIC_API_KEY`: Your service provider API key.
   - `DEBUG`: Set to `False` for production-like behavior.
   - `FLASK_ENV`: Set to `development` for local work.

*Note: If any secrets were previously committed to version control, they must be considered compromised and rotated immediately.*

### 3. Backend Setup (Python)

It is recommended to use a virtual environment.

```bash
# Create and activate virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# Run database migrations
flask db upgrade
```

### 4. Frontend Setup (Node.js)

```bash
# Install frontend dependencies
npm install

# Build assets or start development server
npm run dev
```

### 5. Application Entry Point

To start the application from the command line, use the following commands from the project root:

**Backend (Python):**
```bash
python src/app.py
```

**Frontend (Node.js):**
```bash
npm start
```

The application will be accessible at `http://localhost:5000`.

## Security Standards

- **Secrets Management**: Use `os.environ.get()` to access configuration. Never commit `.env` files to version control.
- **Pre-commit Hooks**: To prevent accidental commitment of secrets, this repository uses `gitleaks`. Install and enable the pre-commit hooks:
  ```bash
  pip install pre-commit
  pre-commit install
  ```
- **Debug Mode**: The application must run with `debug=False` in any environment accessible over a network to prevent information disclosure.
- **Input Validation**: All API endpoints must implement strict input validation using schemas (e.g., Marshmallow or Pydantic) before processing any data.
- **Passwords**: Use `werkzeug.security.generate_password_hash` and `check_password_hash` for password management. Use default hashing parameters (do not specify a `method=` parameter) to allow the library to use the strongest available algorithm.
- **Access Control**: Ensure all sensitive routes are protected by authentication middleware.

## Testing

Run the test suite to ensure the environment is configured correctly:

```bash
pytest
npm test