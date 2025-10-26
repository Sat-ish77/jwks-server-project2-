#!/usr/bin/env python3
"""
JWKS Server with SQLite Database Storage
Project 2: Extends the basic JWKS server to persist keys in a database
"""

import json
import time
import sqlite3
from datetime import datetime, timedelta
from flask import Flask, jsonify, request
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import jwt
import base64

app = Flask(__name__)

# Database file name as specified in requirements
DB_FILE = "totally_not_my_privateKeys.db"

class DatabaseManager:
    """Manages SQLite database operations for key storage"""
    
    def __init__(self, db_file):
        self.db_file = db_file
        self.init_database()
        self.generate_initial_keys()
    
    def get_connection(self):
        """Create a database connection"""
        return sqlite3.connect(self.db_file)
    
    def init_database(self):
        """Initialize database with required schema"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Create keys table as per requirements
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS keys(
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )
        ''')
        
        conn.commit()
        conn.close()
        print(f"Database initialized: {self.db_file}")
    
    def generate_initial_keys(self):
        """Generate initial keys - one valid, one expired"""
        # Check if we already have keys
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM keys")
        count = cursor.fetchone()[0]
        conn.close()
        
        if count == 0:
            # Generate a valid key (expires in 1 hour)
            self.generate_and_store_key(expires_in_hours=1)
            
            # Generate an expired key (expired now)
            self.generate_and_store_key(expires_in_hours=-1)
            
            print("Initial keys generated and stored")
    
    def generate_and_store_key(self, expires_in_hours=1):
        """Generate RSA key pair and store in database"""
        # Generate RSA private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        
        # Serialize private key to PEM format (PKCS8)
        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        # Calculate expiry timestamp (Unix timestamp)
        expiry = int((datetime.utcnow() + timedelta(hours=expires_in_hours)).timestamp())
        
        # Store in database
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Use parameterized query to prevent SQL injection
        cursor.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (private_key_pem, expiry)
        )
        
        kid = cursor.lastrowid
        conn.commit()
        conn.close()
        
        print(f"Generated key with kid={kid}, expires at {expiry}")
        return kid
    
    def get_valid_keys(self):
        """Retrieve all non-expired keys from database"""
        current_time = int(datetime.utcnow().timestamp())
        
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Parameterized query to get valid keys
        cursor.execute(
            "SELECT kid, key, exp FROM keys WHERE exp > ?",
            (current_time,)
        )
        
        keys = cursor.fetchall()
        conn.close()
        
        return keys
    
    def get_expired_key(self):
        """Retrieve an expired key from database"""
        current_time = int(datetime.utcnow().timestamp())
        
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Parameterized query to get expired keys
        cursor.execute(
            "SELECT kid, key, exp FROM keys WHERE exp <= ? LIMIT 1",
            (current_time,)
        )
        
        key = cursor.fetchone()
        conn.close()
        
        return key
    
    def deserialize_private_key(self, key_pem):
        """Convert PEM format back to private key object"""
        return serialization.load_pem_private_key(
            key_pem,
            password=None,
            backend=default_backend()
        )
    
    def get_jwks(self):
        """Generate JWKS from valid keys in database"""
        valid_keys = self.get_valid_keys()
        jwks_keys = []
        
        for kid, key_pem, exp in valid_keys:
            # Deserialize private key
            private_key = self.deserialize_private_key(key_pem)
            public_key = private_key.public_key()
            
            # Get public key numbers for JWK format
            public_numbers = public_key.public_numbers()
            
            # Convert to base64url encoding
            n = self._int_to_base64url(public_numbers.n)
            e = self._int_to_base64url(public_numbers.e)
            
            jwk = {
                "kty": "RSA",
                "kid": str(kid),
                "use": "sig",
                "alg": "RS256",
                "n": n,
                "e": e
            }
            jwks_keys.append(jwk)
        
        return {"keys": jwks_keys}
    
    def _int_to_base64url(self, val):
        """Convert integer to base64url encoding"""
        byte_length = (val.bit_length() + 7) // 8
        val_bytes = val.to_bytes(byte_length, byteorder='big')
        return base64.urlsafe_b64encode(val_bytes).decode('utf-8').rstrip('=')

# Initialize database manager
db_manager = DatabaseManager(DB_FILE)

@app.route('/.well-known/jwks.json', methods=['GET'])
def jwks():
    """JWKS endpoint - returns public keys in JWKS format"""
    try:
        jwks_data = db_manager.get_jwks()
        return jsonify(jwks_data), 200
    except Exception as e:
        print(f"Error in jwks endpoint: {e}")
        return jsonify({"error": "Internal server error"}), 500

@app.route('/auth', methods=['POST'])
def auth():
    """Authentication endpoint - returns JWT"""
    try:
        # Check for HTTP Basic Auth (username/password)
        auth_header = request.authorization
        username = "userABC"
        
        if auth_header:
            username = auth_header.username
            password = auth_header.password
            print(f"Auth attempt - Username: {username}")
        
        # Check for JSON payload
        if request.is_json:
            data = request.get_json()
            username = data.get('username', 'userABC')
            password = data.get('password', 'password123')
            print(f"Auth attempt (JSON) - Username: {username}")
        
        # Check if expired parameter is present
        expired_param = request.args.get('expired')
        
        if expired_param is not None:
            # Use expired key
            key_data = db_manager.get_expired_key()
            if not key_data:
                # If no expired key exists, generate one
                kid = db_manager.generate_and_store_key(expires_in_hours=0)
                key_data = db_manager.get_expired_key()
            
            kid, key_pem, exp = key_data
            
            # Create JWT with expired timestamp
            payload = {
                "sub": username,
                "iat": int(time.time()),
                "exp": exp  # Use expired timestamp from database
            }
        else:
            # Use valid key
            valid_keys = db_manager.get_valid_keys()
            if not valid_keys:
                # Generate a new valid key if none exist
                kid = db_manager.generate_and_store_key(expires_in_hours=1)
                valid_keys = db_manager.get_valid_keys()
            
            kid, key_pem, exp = valid_keys[0]
            
            # Create JWT with valid expiry (1 hour from now)
            payload = {
                "sub": username,
                "iat": int(time.time()),
                "exp": int(time.time()) + 3600  # 1 hour from now
            }
        
        # Deserialize private key
        private_key = db_manager.deserialize_private_key(key_pem)
        
        # Create JWT header with kid
        headers = {"kid": str(kid)}
        
        # Sign JWT with private key
        token = jwt.encode(
            payload=payload,
            key=private_key,
            algorithm="RS256",
            headers=headers
        )
        
        return jsonify({"token": token}), 200
        
    except Exception as e:
        print(f"Error in auth endpoint: {e}")
        return jsonify({"error": "Authentication failed"}), 401

@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return jsonify({"error": "Not found"}), 404

@app.errorhandler(405)
def method_not_allowed(error):
    """Handle 405 errors"""
    return jsonify({"error": "Method not allowed"}), 405

if __name__ == '__main__':
    print("="*60)
    print("Starting JWKS Server with SQLite Database on port 8080...")
    print("="*60)
    print(f"Database file: {DB_FILE}")
    print("Endpoints:")
    print("  GET /.well-known/jwks.json - JWKS endpoint")
    print("  POST /auth - Authentication endpoint")
    print("  POST /auth?expired - Authentication with expired key")
    print("="*60)
    app.run(host='0.0.0.0', port=8080, debug=True)
