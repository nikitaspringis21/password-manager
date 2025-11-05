# Secure Password Manager

A web-based password manager built with Python Flask featuring military-grade security measures including protection against SQL injection, CSRF attacks, and XSS vulnerabilities.

## Security Features

### 🔒 **Encryption & Password Protection**
- **AES-256 Encryption**: All passwords are encrypted using Fernet symmetric encryption (AES-256)
- **Bcrypt Hashing**: User passwords are hashed using bcrypt with salt
- **Zero Knowledge**: Server never stores plaintext passwords

### 🛡️ **Web Security Protections**
- **SQL Injection Prevention**: Uses SQLAlchemy ORM with parameterized queries
- **CSRF Protection**: Flask-WTF provides CSRF tokens for all forms
- **XSS Protection**: 
  - Content Security Policy headers
  - Input validation and sanitization
  - Template escaping enabled by default
- **Security Headers**: X-Content-Type-Options, X-Frame-Options, X-XSS-Protection

### 🔐 **Authentication & Session Security**
- **Secure Session Management**: Flask-Login handles user sessions
- **Password Strength Requirements**: Minimum 8 characters
- **User Input Validation**: Comprehensive form validation

## Features

- **User Registration & Authentication**
- **Secure Password Storage**: Encrypted with individual user access
- **Password Generator**: Customizable password generation with various options
- **Modern UI**: Responsive Bootstrap 5 interface
- **View/Hide Passwords**: Toggle password visibility
- **Copy to Clipboard**: Easy password copying
- **Search & Organize**: Manage multiple passwords efficiently

## Quick Start

### 1. Installation

```bash
# Clone or navigate to the project directory
cd password-manager

# Install dependencies (virtual environment is automatically configured)
# Dependencies are already installed: Flask, Flask-WTF, Flask-SQLAlchemy, etc.
```

### 2. Environment Configuration

```bash
# Copy the example environment file
cp .env.example .env

# Edit .env with your secure values
# Generate a secure SECRET_KEY:
python -c "import secrets; print(secrets.token_hex(32))"

# The MASTER_KEY for encryption will be auto-generated on first run
```

**Important**: Never commit your actual `.env` file to version control!

### 3. Run the Application

```bash
# Start the Flask development server
python app.py
```

The application will be available at `http://127.0.0.1:5000`

### 4. First Use

1. Visit the application in your web browser
2. Click "Get Started" to create an account
3. Register with a username, email, and strong password
4. Log in and start adding your passwords

## Project Structure

```
password-manager/
├── app.py                 # Main Flask application
├── requirements.txt       # Python dependencies
├── .env                  # Environment variables (keep secure!)
├── templates/            # HTML templates
│   ├── base.html         # Base template with security headers
│   ├── index.html        # Landing page
│   ├── login.html        # Login form
│   ├── register.html     # Registration form
│   ├── dashboard.html    # Password vault
│   └── add_password.html # Add new password
└── static/              # Static files (CSS, JS, images)
```

## Security Implementation Details

### SQL Injection Prevention
- Uses SQLAlchemy ORM exclusively
- All database queries use parameterized statements
- No raw SQL concatenation

### CSRF Protection
- Flask-WTF automatically generates CSRF tokens
- All forms include `{{ form.hidden_tag() }}` for CSRF protection
- CSRF tokens validated on all POST requests

### XSS Protection
- Jinja2 auto-escaping enabled
- Content Security Policy headers
- Input validation on all forms
- No user content rendered as raw HTML

### Password Security
- Passwords encrypted with Fernet (AES-256 in CBC mode)
- Separate encryption key from application secret
- User passwords hashed with bcrypt
- Password strength requirements enforced

## Development Notes

### Database Schema
- **Users**: id, username, email, password_hash
- **Passwords**: id, site_name, username, encrypted_password, notes, user_id

### Security Headers Applied
```python
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 1; mode=block
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net
```

## Production Deployment Considerations

1. **Change Default Keys**: Update SECRET_KEY and MASTER_KEY in .env
2. **Use HTTPS**: Always serve over encrypted connections
3. **Database Security**: Use PostgreSQL/MySQL with proper access controls
4. **Environment Variables**: Store secrets in environment, not files
5. **Regular Updates**: Keep dependencies updated for security patches
6. **Backup Strategy**: Implement secure backup procedures
7. **Monitoring**: Add logging and monitoring for security events

## License

This project is provided as-is for educational and personal use. Please review and test thoroughly before any production use.
