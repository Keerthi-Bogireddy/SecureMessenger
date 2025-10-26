# app.py

import os
import base64
import bcrypt
import bleach
import click
from functools import wraps
from datetime import datetime

from flask import Flask, render_template, redirect, url_for, request, flash, session, g
from flask_sqlalchemy import SQLAlchemy

from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Signature import pkcs1_15
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# --- Configuration and Initialization ---
# Assuming your config.py is correct
from config import Config 
app = Flask(__name__)
app.config.from_object(Config)
db = SQLAlchemy(app)

# --- Database Models ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    rsa_public_key = db.Column(db.LargeBinary)
    rsa_private_key = db.Column(db.LargeBinary) 

    def set_password(self, password):
        self.password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    def check_password(self, password):
        return bcrypt.checkpw(password.encode('utf-8'), self.password_hash)
    
class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender = db.Column(db.String(64), nullable=False)
    recipient = db.Column(db.String(64), nullable=False)
    # Stored as LargeBinary (bytes) to match Cryptodome output
    encrypted_message = db.Column(db.LargeBinary, nullable=False) 
    signature = db.Column(db.LargeBinary, nullable=False)
    is_decrypted = db.Column(db.Boolean, default=False) 
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


# --- Helper Functions and Decorators ---

# FIX: Define the required decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# --- Cryptography Functions ---

def aes_encrypt(plaintext, key):
    # AES-256 in CBC mode for bulk data encryption
    iv = get_random_bytes(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    cipher_bytes = cipher.encrypt(pad(plaintext.encode('utf-8'), AES.block_size))
    # Return Base64 encoded string of IV + Ciphertext
    return base64.b64encode(iv + cipher_bytes).decode('utf-8')

def aes_decrypt(ciphertext_b64, key):
    # Decode from Base64
    cipher_bytes_full = base64.b64decode(ciphertext_b64)
    iv = cipher_bytes_full[:AES.block_size]
    cipher_bytes = cipher_bytes_full[AES.block_size:]
    
    cipher = AES.new(key, AES.MODE_CBC, iv)
    # Decrypt and unpad
    decrypted_bytes = unpad(cipher.decrypt(cipher_bytes), AES.block_size)
    
    # Return the plaintext string
    return decrypted_bytes.decode('utf-8')

def rsa_sign(message, private_key_pem):
    """RSA Digital Signature Generation"""
    # Import private key
    private_key = RSA.import_key(private_key_pem)
    
    # Message must be bytes for hashing
    message_bytes = message.encode('utf-8') 
    h = SHA256.new(message_bytes)
    
    # Sign the hash using the private key
    signer = pkcs1_15.new(private_key)
    signature = signer.sign(h)
    
    # Return Base64 encoded string of the signature
    return base64.b64encode(signature).decode('utf-8')

def rsa_verify(message_bytes, signature_b64, public_key_pem):
    """RSA Digital Signature Verification"""
    try:
        public_key = RSA.import_key(public_key_pem)
    except ValueError:
        return False # Invalid key format

    # Hash the MESSAGE BYTES (must match the format used during signing)
    h = SHA256.new(message_bytes) 
    signature = base64.b64decode(signature_b64)
    
    try:
        pkcs1_15.new(public_key).verify(h, signature)
        return True # Verification successful
    except (ValueError, TypeError):
        return False # Verification failed (Integrity check failed)


# --- Routes ---

@app.before_request
def load_logged_in_user():
    user_id = session.get('user_id')
    if user_id is None:
        g.user = None
    else:
        g.user = User.query.get(user_id)

@app.route('/')
@login_required
def index():
    user_id = session.get('user_id')
    if not user_id: return redirect(url_for('login')) 
        
    current_user = User.query.get(user_id)
    if not current_user: return redirect(url_for('logout'))
        
    current_user_username = current_user.username
    
    # FIX: Query: messages where recipient is current user AND is_decrypted is False
    pending_messages = Message.query.filter(
        Message.recipient == current_user_username,
        Message.is_decrypted == False
    ).order_by(Message.timestamp.desc()).all()
    
    # FIX: Pass all necessary data to the template
    return render_template('index.html', pending_messages=pending_messages, current_user=current_user)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        if User.query.filter_by(username=username).first():
            flash('Username already exists.', 'danger')
            return redirect(url_for('register'))
        
        # 1. RSA Key Generation (2048-bit)
        key = RSA.generate(2048)
        private_key = key.export_key('PEM')
        public_key = key.publickey().export_key('PEM')
        
        # 2. Create new user
        new_user = User(username=username, rsa_public_key=public_key, rsa_private_key=private_key)
        new_user.set_password(password)

        try:
            db.session.add(new_user)
            db.session.commit()
            flash(f'Registration successful for {username}. Your secure key pair is generated!', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            flash(f'Registration error: {e}', 'danger')
            db.session.rollback()

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        user = User.query.filter_by(username=username).first()
        
        if user and user.check_password(password):
            session['user_id'] = user.id
            session['username'] = user.username
            flash(f'Welcome back, {username}! Hybrid Cryptosystem ready.', 'primary')
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password.', 'danger')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.pop('user_id', None)
    session.pop('username', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


@app.route('/send', methods=['POST'])
@login_required
def send_message():
    # 1. Input/User Check
    if not g.user:
        flash('Session invalid. Please log in.', 'danger')
        return redirect(url_for('logout'))

    sender_username = g.user.username
    recipient_username = request.form['recipient_username']
    message = request.form['message']

    recipient = User.query.filter_by(username=recipient_username).first()
    if not recipient:
        flash(f'Recipient user "{recipient_username}" not found.', 'danger')
        return redirect(url_for('index'))

    # 2. XSS Prevention (Security check, Unit V)
    safe_message = bleach.clean(message)
    
    # 3. Hybrid Cryptography Operations

    # Step A: Establish Session Key (Simulated DH/Key Exchange)
    session_key = SHA256.new(b'SharedSecretKey123').digest() # 32 bytes for AES-256
    
    # Step B: AES Encryption (Confidentiality, Unit II)
    encrypted_message = aes_encrypt(safe_message, session_key)
    
    # Step C: RSA Digital Signature (Integrity & Non-repudiation, Unit II)
    signature = rsa_sign(safe_message, g.user.rsa_private_key)

    # 4. Persistence (Save to DB, replacing session)
    try:
        new_message = Message(
            sender=sender_username,
            recipient=recipient_username,
            # CRITICAL FIX: Encode the strings back to bytes for the LargeBinary column
            encrypted_message=encrypted_message.encode('utf-8'), 
            signature=signature.encode('utf-8')                 
        )
        db.session.add(new_message)
        db.session.commit()
        flash('Message sent, encrypted, and digitally signed! Ready for recipient.', 'success')
    except Exception as e:
        flash(f'Database Save Error: {e}', 'danger')
        db.session.rollback()

    return redirect(url_for('index'))


@app.route('/decrypt_message/<int:message_id>', methods=['POST'])
@login_required
def decrypt_message(message_id):
    # 1. Retrieve the message from the database
    data = Message.query.get_or_404(message_id)
    
    # 2. Authorization Check: ONLY the intended recipient can decrypt
    if g.user.username != data.recipient:
        flash('Unauthorized: You can only decrypt messages sent to you!', 'danger')
        return redirect(url_for('index'))

    sender_public_key = User.query.filter_by(username=data.sender).first().rsa_public_key

    # 3. Establish Session Key
    session_key = SHA256.new(b'SharedSecretKey123').digest()

    # 4. AES Decryption & RSA Verification
    try:
        # Decode encrypted_message and signature back to strings for crypto functions
        encrypted_message_str = data.encrypted_message.decode('utf-8')
        signature_str = data.signature.decode('utf-8')
        
        # AES Decrypt
        decrypted_message = aes_decrypt(encrypted_message_str, session_key)
        flash(f'Decrypted Message: {decrypted_message}', 'success')

        # Prepare for RSA verification: message must be bytes
        message_bytes = decrypted_message.encode('utf-8') 
        is_valid = rsa_verify(message_bytes, signature_str, sender_public_key) 
        
        if is_valid:
            flash('Digital Signature VERIFIED! Integrity and Non-Repudiation confirmed.', 'success')
            
            # MARK MESSAGE AS DECRYPTED after success
            data.is_decrypted = True
            db.session.commit()
            
        else:
            flash('Digital Signature FAILED! Message integrity compromised or sender is fake!', 'danger')
            # Rollback is optional here since no change was committed yet, but safe practice
            # db.session.rollback() 

    except Exception as e:
        flash(f'Decryption Failed: Ciphertext or Key is incorrect. ({e})', 'danger')
        db.session.rollback()

    return redirect(url_for('index'))


# --- CLI Commands ---

@app.cli.command('init-db')
def init_db_command():
    """Clear existing data and create new tables."""
    # CRITICAL FIX: Run DB operations within the application context
    with app.app_context(): 
        db.drop_all()
        db.create_all()
        click.echo('Initialized the database.')

if __name__ == '__main__':
    app.run(debug=True)