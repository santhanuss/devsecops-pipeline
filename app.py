from flask import Flask, request
import os

app = Flask(__name__)

# SECURITY ISSUE 1: Hardcoded secrets
SECRET_KEY = "super_secret_password_123"
API_KEY = "sk-1234567890abcdef"
DATABASE_PASSWORD = "admin123"

# SECURITY ISSUE 2: SQL Injection vulnerability
@app.route('/user')
def get_user():
    username = request.args.get('name')
    query = f"SELECT * FROM users WHERE name = '{username}'"
    return query

# SECURITY ISSUE 3: Debug mode in production
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=8080)
