from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from functools import wraps
import requests
import yaml
import json
import os
from datetime import datetime

# Configuration
API_BASE_URL = os.getenv('FIREWALL_API_URL', 'http://localhost:8080/api')

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'your-secret-key-change-in-production')

# Authentication decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Routes
@app.route('/')
@login_required
def index():
    """Dashboard page"""
    return render_template('index.html', title='Панель управления')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page"""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # Simple authentication (in production, use proper auth)
        if username == os.getenv('ADMIN_USER', 'admin') and password == os.getenv('ADMIN_PASS', 'password'):
            session['logged_in'] = True
            return redirect(url_for('index'))
        else:
            return render_template('login.html', error='Неверные учетные данные')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    """Logout"""
    session.pop('logged_in', None)
    return redirect(url_for('login'))

@app.route('/rules')
@login_required
def rules():
    """Rule management page"""
    try:
        response = requests.get(f'{API_BASE_URL}/rules')
        rules = response.json() if response.status_code == 200 else []
    except:
        rules = []
    
    return render_template('rules.html', title='Управление правилами', rules=rules)

@app.route('/nat')
@login_required
def nat():
    """NAT configuration page"""
    try:
        response = requests.get(f'{API_BASE_URL}/nat')
        nat_rules = response.json() if response.status_code == 200 else []
    except:
        nat_rules = []
    
    return render_template('nat.html', title='NAT конфигурация', nat_rules=nat_rules)

@app.route('/logs')
@login_required
def logs():
    """Log viewer page"""
    return render_template('logs.html', title='Просмотр логов')

# API routes for frontend
@app.route('/api/rules', methods=['GET', 'POST'])
@login_required
def api_rules():
    """API endpoint for rules"""
    if request.method == 'GET':
        try:
            response = requests.get(f'{API_BASE_URL}/rules')
            return jsonify(response.json() if response.status_code == 200 else [])
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    elif request.method == 'POST':
        try:
            data = request.json
            response = requests.post(f'{API_BASE_URL}/rules', json=data)
            return jsonify(response.json() if response.status_code == 200 else {}), response.status_code
        except Exception as e:
            return jsonify({'error': str(e)}), 500

@app.route('/api/rules/<rule_id>', methods=['PUT', 'DELETE'])
@login_required
def api_rule_detail(rule_id):
    """API endpoint for a specific rule"""
    if request.method == 'PUT':
        try:
            data = request.json
            response = requests.put(f'{API_BASE_URL}/rules/{rule_id}', json=data)
            return jsonify(response.json() if response.status_code == 200 else {}), response.status_code
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    elif request.method == 'DELETE':
        try:
            response = requests.delete(f'{API_BASE_URL}/rules/{rule_id}')
            return jsonify({}), response.status_code
        except Exception as e:
            return jsonify({'error': str(e)}), 500

@app.route('/api/nat', methods=['GET', 'POST'])
@login_required
def api_nat():
    """API endpoint for NAT rules"""
    if request.method == 'GET':
        try:
            response = requests.get(f'{API_BASE_URL}/nat')
            return jsonify(response.json() if response.status_code == 200 else [])
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    elif request.method == 'POST':
        try:
            data = request.json
            response = requests.post(f'{API_BASE_URL}/nat', json=data)
            return jsonify(response.json() if response.status_code == 200 else {}), response.status_code
        except Exception as e:
            return jsonify({'error': str(e)}), 500

@app.route('/api/logs')
@login_required
def api_logs():
    """API endpoint for logs"""
    try:
        limit = request.args.get('limit', 100, type=int)
        response = requests.get(f'{API_BASE_URL}/logs?limit={limit}')
        return jsonify(response.json() if response.status_code == 200 else [])
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/stats')
@login_required
def api_stats():
    """API endpoint for statistics"""
    try:
        response = requests.get(f'{API_BASE_URL}/stats')
        return jsonify(response.json() if response.status_code == 200 else {})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)