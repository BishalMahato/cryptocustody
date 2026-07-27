"""
app.py - CryptoCustody Web Application
A complete PKI-based secure document signing and authentication system.
"""

import os
import secrets
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.utils import secure_filename

from config import Config
from models import User, KeyPair, DigitalCertificate, SignedDocument, EncryptedPackage
from crypto_engine import CryptoEngine
from key_manager import KeyManager
from hybrid_encryptor import HybridEncryptor
from forward_secrecy import ForwardSecrecy

# Initialize Flask app
app = Flask(__name__)
app.config.from_object(Config)

# Initialize cryptographic components
crypto_engine = CryptoEngine(ca_name=Config.CA_NAME)
key_manager = KeyManager(keystore_dir=str(Config.KEYSTORE_DIR))
hybrid_encryptor = HybridEncryptor()
forward_secrecy = ForwardSecrecy()

# In-memory storage (in production, use a database)
users_db = {}
documents_db = {}
encrypted_messages_db = {}


@app.route('/')
def index():
    """Home page."""
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration with key pair generation and certificate issuance."""
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        
        if not username or not email or not password:
            flash('All fields are required', 'error')
            return redirect(url_for('register'))
        
        if username in users_db:
            flash('Username already exists', 'error')
            return redirect(url_for('register'))
        
        try:
            # Generate RSA key pair
            key_pair = crypto_engine.generate_user_keypair(2048)
            
            # Issue X.509 certificate
            certificate = crypto_engine.issue_certificate(username, key_pair.public_key_pem)
            
            # Save to PKCS#12 keystore
            keystore_path = key_manager.save_to_pkcs12(key_pair, certificate, password)
            
            # Store user data
            user = User(
                username=username,
                email=email,
                key_pair=key_pair,
                certificate=certificate
            )
            users_db[username] = {
                'user': user,
                'password': password,  # In production, hash this!
                'keystore_path': keystore_path
            }
            
            flash(f'Registration successful! Certificate serial: {certificate.serial_number}', 'success')
            return redirect(url_for('login'))
            
        except Exception as e:
            flash(f'Registration failed: {str(e)}', 'error')
            return redirect(url_for('register'))
    
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """User authentication via challenge-response."""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if username not in users_db:
            flash('User not found', 'error')
            return redirect(url_for('login'))
        
        user_data = users_db[username]
        
        if user_data['password'] != password:
            flash('Invalid password', 'error')
            return redirect(url_for('login'))
        
        try:
            # Challenge-response authentication
            challenge = secrets.token_bytes(32)
            
            # Load private key from PKCS#12
            private_key_pem, _ = key_manager.load_from_pkcs12(
                user_data['keystore_path'], password
            )
            
            # Sign challenge with private key
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.primitives import hashes, serialization
            
            private_key = serialization.load_pem_private_key(private_key_pem, password=None)
            response = private_key.sign(challenge, padding.PKCS1v15(), hashes.SHA256())
            
            # Verify with public key
            public_key = serialization.load_pem_public_key(
                user_data['user'].key_pair.public_key_pem
            )
            public_key.verify(response, challenge, padding.PKCS1v15(), hashes.SHA256())
            
            # Set session
            session['username'] = username
            session['authenticated'] = True
            session.permanent = True
            
            flash('Authentication successful! Private key verified.', 'success')
            return redirect(url_for('dashboard'))
            
        except Exception as e:
            flash(f'Authentication failed: {str(e)}', 'error')
            return redirect(url_for('login'))
    
    return render_template('login.html')


@app.route('/logout')
def logout():
    """Logout user."""
    session.clear()
    flash('Logged out successfully', 'success')
    return redirect(url_for('index'))


@app.route('/dashboard')
def dashboard():
    """User dashboard."""
    if 'username' not in session:
        flash('Please login first', 'error')
        return redirect(url_for('login'))
    
    user_data = users_db[session['username']]
    user = user_data['user']
    
    return render_template('dashboard.html', user=user)


@app.route('/sign_document', methods=['GET', 'POST'])
def sign_document():
    """Sign a document with user's private key."""
    if 'username' not in session:
        flash('Please login first', 'error')
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        username = session['username']
        user_data = users_db[username]
        
        # Handle file upload or text input
        if 'file' in request.files and request.files['file'].filename:
            file = request.files['file']
            filename = secure_filename(file.filename)
            content = file.read()
        else:
            content = request.form.get('content', '').encode('utf-8')
            filename = request.form.get('filename', 'document.txt')
        
        if not content:
            flash('No content provided', 'error')
            return redirect(url_for('sign_document'))
        
        try:
            # Sign the document
            signed_doc = crypto_engine.sign_document(
                content,
                filename,
                user_data['user'].key_pair.private_key_pem,
                user_data['user'].certificate
            )
            
            # Store signed document
            doc_id = f"{filename}_{len(documents_db)}"
            documents_db[doc_id] = {
                'content': content,
                'signed_doc': signed_doc,
                'signer': username
            }
            
            flash(f'Document "{filename}" signed successfully!', 'success')
            return redirect(url_for('dashboard'))
            
        except Exception as e:
            flash(f'Signing failed: {str(e)}', 'error')
            return redirect(url_for('sign_document'))
    
    return render_template('sign_document.html')


@app.route('/verify_document', methods=['GET', 'POST'])
def verify_document():
    """Verify a signed document."""
    if request.method == 'POST':
        doc_id = request.form.get('doc_id')
        
        if doc_id not in documents_db:
            flash('Document not found', 'error')
            return redirect(url_for('verify_document'))
        
        doc_data = documents_db[doc_id]
        
        try:
            # Verify the document
            success, message = crypto_engine.verify_document(
                doc_data['content'],
                doc_data['signed_doc']
            )
            
            if success:
                flash(f'Verification: {message}', 'success')
            else:
                flash(f'Verification: {message}', 'error')
            
            return render_template('verify_document.html', 
                                 doc_id=doc_id,
                                 success=success,
                                 message=message,
                                 doc_data=doc_data)
            
        except Exception as e:
            flash(f'Verification failed: {str(e)}', 'error')
            return redirect(url_for('verify_document'))
    
    # List all signed documents
    return render_template('verify_document.html', documents=documents_db)


@app.route('/encrypt_message', methods=['GET', 'POST'])
def encrypt_message():
    """Encrypt a message using hybrid encryption."""
    if 'username' not in session:
        flash('Please login first', 'error')
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        recipient = request.form.get('recipient')
        message = request.form.get('message', '').encode('utf-8')
        
        if not recipient or not message:
            flash('Recipient and message are required', 'error')
            return redirect(url_for('encrypt_message'))
        
        if recipient not in users_db:
            flash('Recipient not found', 'error')
            return redirect(url_for('encrypt_message'))
        
        try:
            recipient_data = users_db[recipient]
            
            # Encrypt using hybrid encryption
            package = hybrid_encryptor.encrypt(
                message,
                recipient_data['user'].key_pair.public_key_pem,
                recipient_data['user'].certificate
            )
            
            # Store encrypted message
            msg_id = f"enc_{len(encrypted_messages_db)}"
            encrypted_messages_db[msg_id] = {
                'package': package,
                'sender': session['username'],
                'recipient': recipient
            }
            
            flash(f'Message encrypted for {recipient} successfully!', 'success')
            return redirect(url_for('dashboard'))
            
        except Exception as e:
            flash(f'Encryption failed: {str(e)}', 'error')
            return redirect(url_for('encrypt_message'))
    
    # List users for recipient selection
    return render_template('encrypt_message.html', users=list(users_db.keys()))


@app.route('/decrypt_message', methods=['GET', 'POST'])
def decrypt_message():
    """Decrypt a message."""
    if 'username' not in session:
        flash('Please login first', 'error')
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        msg_id = request.form.get('msg_id')
        
        if msg_id not in encrypted_messages_db:
            flash('Message not found', 'error')
            return redirect(url_for('decrypt_message'))
        
        msg_data = encrypted_messages_db[msg_id]
        username = session['username']
        
        if msg_data['recipient'] != username:
            flash('You are not the intended recipient', 'error')
            return redirect(url_for('decrypt_message'))
        
        try:
            user_data = users_db[username]
            
            # Decrypt the message
            plaintext = hybrid_encryptor.decrypt(
                msg_data['package'],
                user_data['user'].key_pair.private_key_pem
            )
            
            return render_template('decrypt_message.html',
                                 msg_id=msg_id,
                                 plaintext=plaintext.decode('utf-8'),
                                 sender=msg_data['sender'])
            
        except Exception as e:
            flash(f'Decryption failed: {str(e)}', 'error')
            return redirect(url_for('decrypt_message'))
    
    # List messages for current user
    user_messages = {k: v for k, v in encrypted_messages_db.items() 
                     if v['recipient'] == session.get('username')}
    return render_template('decrypt_message.html', messages=user_messages)


@app.route('/admin')
def admin():
    """Admin panel for certificate management."""
    if 'username' not in session:
        flash('Please login first', 'error')
        return redirect(url_for('login'))
    
    return render_template('admin.html', users=users_db)


@app.route('/admin/revoke/<username>')
def revoke_certificate(username):
    """Revoke a user's certificate."""
    if 'username' not in session:
        flash('Please login first', 'error')
        return redirect(url_for('login'))
    
    if username not in users_db:
        flash('User not found', 'error')
        return redirect(url_for('admin'))
    
    try:
        serial = users_db[username]['user'].certificate.serial_number
        crypto_engine.revoke_certificate(serial)
        users_db[username]['user'].certificate.revoke()
        
        flash(f'Certificate for {username} revoked (Serial: {serial})', 'success')
    except Exception as e:
        flash(f'Revocation failed: {str(e)}', 'error')
    
    return redirect(url_for('admin'))


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)