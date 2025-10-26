# JWKS Server with SQLite - Project 2

A RESTful JWKS server that uses SQLite to store RSA key pairs for JWT verification. This extends Project 1 by adding database persistence.

## Author
sw0585

## Features
- SQLite database for persistent key storage
- Parameterized queries to prevent SQL injection
- JWT signing with RSA keys
- Support for expired keys (for testing)
- RESTful API endpoints

## Setup

Create virtual environment and install dependencies:
```bash
python3 -m virtualenv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Running the Server
```bash
python3 jwks_server.py
```

Server runs on port 8080.

## API Endpoints

### GET /.well-known/jwks.json
Returns valid (non-expired) public keys in JWKS format.

### POST /auth
Authenticates user and returns JWT. Accepts:
- HTTP Basic Auth
- JSON payload: `{"username": "userABC", "password": "password123"}`

### POST /auth?expired
Returns JWT signed with an expired key for testing purposes.

## Database

- File: `totally_not_my_privateKeys.db`
- Table: `keys` with columns `kid`, `key`, `exp`
- Keys stored in PEM format

## Testing

Run the test suite:
```bash
python3 test_jwks_server.py
```

## Gradebot Results

Score: 65/65 on automated tests
