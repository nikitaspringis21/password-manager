import base64
import os
import secrets
from typing import Optional

from cryptography.fernet import Fernet
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect, FlaskForm
from wtforms import PasswordField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Email, EqualTo, Length

from dotenv import load_dotenv

load_dotenv()


def env_to_bool(raw_value: str) -> bool:
    return str(raw_value).strip().lower() in {'1', 'true', 't', 'yes', 'on'}


app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', secrets.token_hex(32))
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///password_manager.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
is_dev_env = os.getenv('FLASK_ENV', '').lower() == 'development'
secure_default = 'false' if is_dev_env else 'true'
app.config['SESSION_COOKIE_SECURE'] = env_to_bool(os.getenv('SESSION_COOKIE_SECURE', secure_default))
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Strict'
app.config['REMEMBER_COOKIE_SECURE'] = env_to_bool(os.getenv('REMEMBER_COOKIE_SECURE', secure_default))
app.config['REMEMBER_COOKIE_HTTPONLY'] = True

# Security configurations
app.config['WTF_CSRF_ENABLED'] = True
app.config['WTF_CSRF_TIME_LIMIT'] = 3600  # 1 hour

# Initialize extensions
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")

login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access this page.'
login_manager.login_message_category = 'info'

# Models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    master_password_hash = db.Column(db.String(128), nullable=False)
    master_key_salt = db.Column(db.String(64), nullable=False)
    passwords = db.relationship('Password', backref='user', lazy=True, cascade='all, delete-orphan')

class Password(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    site_name = db.Column(db.String(100), nullable=False)
    username = db.Column(db.String(100), nullable=False)
    encrypted_password = db.Column(db.Text, nullable=False)
    notes = db.Column(db.Text)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Forms with CSRF protection
class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=4, max=20)])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8)])
    confirm_password = PasswordField('Confirm Password', 
                                   validators=[DataRequired(), EqualTo('password')])
    master_password = PasswordField('Master Password', validators=[DataRequired(), Length(min=12)])
    confirm_master_password = PasswordField('Confirm Master Password',
                                            validators=[DataRequired(), EqualTo('master_password')])
    submit = SubmitField('Sign Up')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    master_password = PasswordField('Master Password', validators=[DataRequired()])
    submit = SubmitField('Sign In')

class PasswordForm(FlaskForm):
    site_name = StringField('Site Name', validators=[DataRequired(), Length(max=100)])
    username = StringField('Username', validators=[DataRequired(), Length(max=100)])
    password = PasswordField('Password', validators=[DataRequired()])
    notes = TextAreaField('Notes')
    submit = SubmitField('Save Password')

# Utility functions
def derive_encryption_key(master_password: str, salt: str) -> str:
    """Derive a Fernet-compatible key from the user's master password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=base64.urlsafe_b64decode(salt.encode()),
        iterations=390000,
        backend=default_backend(),
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
    return key.decode()


def get_cipher_from_session() -> Optional[Fernet]:
    """Fetch a Fernet cipher using the key stored in the session."""
    encryption_key = session.get('encryption_key')
    if not encryption_key:
        return None
    return Fernet(encryption_key.encode())


def encrypt_password(password: str, cipher: Fernet) -> str:
    """Encrypt password using the provided Fernet cipher."""
    return cipher.encrypt(password.encode()).decode()


def decrypt_password(encrypted_password: str, cipher: Fernet) -> str:
    """Decrypt password using the provided Fernet cipher."""
    return cipher.decrypt(encrypted_password.encode()).decode()


@app.before_request
def set_csp_nonce():
    g.csp_nonce = base64.b64encode(os.urandom(16)).decode()


@app.after_request
def add_security_headers(response):
    # XSS & clickjacking protection
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    nonce = getattr(g, 'csp_nonce', '')
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        f"script-src 'self' https://cdn.jsdelivr.net 'nonce-{nonce}'; "
        f"style-src 'self' https://cdn.jsdelivr.net 'nonce-{nonce}'; "
        "font-src 'self' https://cdn.jsdelivr.net; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    )
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response

# Routes
@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5/minute")
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    
    form = RegistrationForm()
    if form.validate_on_submit():
        # Check if user already exists
        if User.query.filter_by(username=form.username.data).first():
            flash('Username already exists. Choose a different one.', 'danger')
            return render_template('register.html', form=form)
        
        if User.query.filter_by(email=form.email.data).first():
            flash('Email already registered. Choose a different one.', 'danger')
            return render_template('register.html', form=form)
        
        # Create new user
        hashed_password = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        hashed_master_password = bcrypt.generate_password_hash(form.master_password.data).decode('utf-8')
        salt = base64.urlsafe_b64encode(os.urandom(16)).decode()

        user = User(
            username=form.username.data,
            email=form.email.data,
            password_hash=hashed_password,
            master_password_hash=hashed_master_password,
            master_key_salt=salt,
        )
        
        try:
            db.session.add(user)
            db.session.commit()
            flash('Registration successful! You can now log in.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            db.session.rollback()
            flash('Registration failed. Please try again.', 'danger')
    
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10/minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        
        if user and bcrypt.check_password_hash(user.password_hash, form.password.data) and \
                bcrypt.check_password_hash(user.master_password_hash, form.master_password.data):
            login_user(user)
            derived_key = derive_encryption_key(form.master_password.data, user.master_key_salt)
            session['encryption_key'] = derived_key
            next_page = request.args.get('next')
            flash('Logged in successfully!', 'success')
            return redirect(next_page) if next_page else redirect(url_for('dashboard'))
        else:
            flash('Login failed. Please check username, password, and master password.', 'danger')
    
    return render_template('login.html', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    session.pop('encryption_key', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))

@app.route('/dashboard')
@login_required
def dashboard():
    passwords = Password.query.filter_by(user_id=current_user.id).all()
    return render_template('dashboard.html', passwords=passwords)

@app.route('/add_password', methods=['GET', 'POST'])
@login_required
def add_password():
    form = PasswordForm()
    cipher = get_cipher_from_session()
    if not cipher:
        flash('Master key missing. Please log in again to continue.', 'danger')
        return redirect(url_for('logout'))

    if form.validate_on_submit():
        encrypted_pwd = encrypt_password(form.password.data, cipher)
        password_entry = Password(
            site_name=form.site_name.data,
            username=form.username.data,
            encrypted_password=encrypted_pwd,
            notes=form.notes.data,
            user_id=current_user.id
        )
        
        try:
            db.session.add(password_entry)
            db.session.commit()
            flash('Password saved successfully!', 'success')
            return redirect(url_for('dashboard'))
        except Exception as e:
            db.session.rollback()
            flash('Failed to save password. Please try again.', 'danger')
    
    return render_template('add_password.html', form=form)

@app.route('/get_password/<int:password_id>', methods=['POST'])
@login_required
@limiter.limit("30/minute")
def get_password(password_id):
    password_entry = Password.query.filter_by(id=password_id, user_id=current_user.id).first()
    
    if not password_entry:
        return jsonify({'error': 'Password not found'}), 404
    
    cipher = get_cipher_from_session()
    if not cipher:
        abort(403)

    try:
        decrypted_password = decrypt_password(password_entry.encrypted_password, cipher)
        response = jsonify({'password': decrypted_password})
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Pragma'] = 'no-cache'
        return response
    except Exception as e:
        return jsonify({'error': 'Failed to decrypt password'}), 500

@app.route('/delete_password/<int:password_id>', methods=['POST'])
@login_required
def delete_password(password_id):
    password_entry = Password.query.filter_by(id=password_id, user_id=current_user.id).first()
    
    if not password_entry:
        flash('Password not found.', 'danger')
        return redirect(url_for('dashboard'))
    
    try:
        db.session.delete(password_entry)
        db.session.commit()
        flash('Password deleted successfully!', 'success')
    except Exception as e:
        db.session.rollback()
        flash('Failed to delete password. Please try again.', 'danger')
    
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(host='127.0.0.1', port=5000, debug=env_to_bool(os.getenv('FLASK_DEBUG', 'false')))
