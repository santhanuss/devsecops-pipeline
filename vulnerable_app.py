"""
Intentionally Vulnerable Flask Application
For DevSecOps Pipeline Testing
"""

from flask import Flask, request, render_template_string
import os
import random
import sqlite3

app = Flask(__name__)

# SECURITY ISSUE 1: Hardcoded credentials
DATABASE_PASSWORD = "SuperSecret123!"  # CRITICAL: Hardcoded password
API_KEY = "sk-1234567890abcdef1234567890abcdef"  # CRITICAL: Hardcoded API key

# SECURITY ISSUE 2: Insecure random for tokens
def generate_session_token():
    """Generate session token - using insecure random"""
    return str(random.random())  # MEDIUM: Should use secrets module

# SECURITY ISSUE 3: SQL Injection vulnerability
def get_user(username):
    """Fetch user from database - SQL injection vulnerability"""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # CRITICAL: SQL Injection - never concatenate user input
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    
    result = cursor.fetchone()
    conn.close()
    return result

# SECURITY ISSUE 4: XSS vulnerability
@app.route('/search')
def search():
    """Search endpoint with XSS vulnerability"""
    query = request.args.get('q', '')
    
    # CRITICAL: XSS - reflecting user input without sanitization
    template = f"""
    <html>
        <body>
            <h1>Search Results for: {query}</h1>
        </body>
    </html>
    """
    return render_template_string(template)

# SECURITY ISSUE 5: Information disclosure
@app.route('/debug')
def debug_info():
    """Debug endpoint exposing sensitive information"""
    return {
        'database_password': DATABASE_PASSWORD,  # CRITICAL: Exposing secrets
        'api_key': API_KEY,
        'environment': dict(os.environ),  # HIGH: Exposing environment
        'app_secret': app.secret_key
    }

# SECURITY ISSUE 6: Insufficient input validation
@app.route('/upload', methods=['POST'])
def upload_file():
    """File upload without validation"""
    file = request.files.get('file')
    
    if file:
        # HIGH: No file type validation, no size limit
        filename = file.filename  # Path traversal possible
        file.save(f'/tmp/{filename}')
        return {'status': 'uploaded', 'file': filename}
    
    return {'error': 'no file'}, 400

# SECURITY ISSUE 7: Using eval (code injection)
@app.route('/calc')
def calculate():
    """Calculator endpoint with code injection"""
    expression = request.args.get('expr', '1+1')
    
    try:
        # CRITICAL: Code injection - never use eval on user input
        result = eval(expression)
        return {'result': result}
    except Exception as e:
        return {'error': str(e)}, 400

# SECURITY ISSUE 8: Debug mode in production
if __name__ == '__main__':
    # CRITICAL: Debug mode exposes debugger and stack traces
    app.run(host='0.0.0.0', port=8080, debug=True)  # HIGH: Debug enabled
