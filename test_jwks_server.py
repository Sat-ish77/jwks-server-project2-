#!/usr/bin/env python3
"""
Test Suite for JWKS Server with SQLite Database
"""

import unittest
import json
import jwt
import time
import os
import sqlite3
from jwks_server import app, db_manager, DB_FILE

class TestJWKSServerWithDatabase(unittest.TestCase):
    """Test cases for JWKS Server with SQLite"""
    
    def setUp(self):
        """Set up test client"""
        self.app = app.test_client()
        self.app.testing = True
    
    def test_database_file_exists(self):
        """Test that database file is created"""
        self.assertTrue(os.path.exists(DB_FILE))
    
    def test_database_schema(self):
        """Test database has correct schema"""
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        
        cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='keys'"
        )
        table = cursor.fetchone()
        self.assertIsNotNone(table)
        
        cursor.execute("PRAGMA table_info(keys)")
        columns = cursor.fetchall()
        
        column_names = [col[1] for col in columns]
        self.assertIn('kid', column_names)
        self.assertIn('key', column_names)
        self.assertIn('exp', column_names)
        
        conn.close()
    
    def test_database_has_initial_keys(self):
        """Test that database has initial keys"""
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM keys")
        count = cursor.fetchone()[0]
        conn.close()
        
        self.assertGreater(count, 0)
    
    def test_jwks_endpoint_get_method(self):
        """Test JWKS endpoint with GET method"""
        response = self.app.get('/.well-known/jwks.json')
        self.assertEqual(response.status_code, 200)
        
        data = json.loads(response.data)
        self.assertIn('keys', data)
        self.assertIsInstance(data['keys'], list)
    
    def test_auth_endpoint_post_method(self):
        """Test auth endpoint with POST method"""
        response = self.app.post('/auth')
        self.assertEqual(response.status_code, 200)
        
        data = json.loads(response.data)
        self.assertIn('token', data)
    
    def test_auth_with_json_payload(self):
        """Test auth endpoint with JSON payload"""
        response = self.app.post(
            '/auth',
            data=json.dumps({"username": "userABC", "password": "password123"}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 200)
    
    def test_auth_with_expired_parameter(self):
        """Test auth endpoint with expired parameter"""
        response = self.app.post('/auth?expired=true')
        self.assertEqual(response.status_code, 200)
    
    def test_jwt_contains_kid_header(self):
        """Test that JWT contains kid in header"""
        response = self.app.post('/auth')
        data = json.loads(response.data)
        token = data['token']
        
        header = jwt.get_unverified_header(token)
        self.assertIn('kid', header)
        self.assertEqual(header['alg'], 'RS256')
    
    def test_jwt_kid_matches_database(self):
        """Test that JWT kid corresponds to database entry"""
        response = self.app.post('/auth')
        data = json.loads(response.data)
        token = data['token']
        
        header = jwt.get_unverified_header(token)
        kid = int(header['kid'])
        
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("SELECT kid FROM keys WHERE kid = ?", (kid,))
        result = cursor.fetchone()
        conn.close()
        
        self.assertIsNotNone(result)

if __name__ == '__main__':
    try:
        import coverage
        cov = coverage.Coverage()
        cov.start()
        
        suite = unittest.TestLoader().loadTestsFromTestCase(TestJWKSServerWithDatabase)
        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
        
        cov.stop()
        cov.save()
        
        print("\n" + "="*60)
        print("COVERAGE REPORT")
        print("="*60)
        cov.report()
        
    except ImportError:
        print("Running tests without coverage...")
        unittest.main(verbosity=2)
