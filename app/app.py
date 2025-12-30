#!/usr/bin/env python3
"""
Nftables Web Interface - A web application for managing nftables firewall rules
Similar to Suricata but focused on nftables management
"""

import json
import subprocess
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

def run_nft_command(cmd):
    """Execute nft command and return output"""
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, check=True)
        return result.stdout.strip()
    except subprocess.CalledProcessError as e:
        return f"Error: {e.stderr}"

def get_nft_tables():
    """Get all nftables tables"""
    output = run_nft_command("nft list tables -j")
    try:
        data = json.loads(output)
        if 'nftables' in data:
            tables = []
            for item in data['nftables']:
                if 'table' in item:
                    table = item['table']
                    tables.append({
                        'name': table.get('name'),
                        'family': table.get('family', 'ip'),
                        'handle': table.get('handle')
                    })
            return tables
        return []
    except json.JSONDecodeError:
        return []

def get_nft_chains(table_name, family='ip'):
    """Get all chains in a specific table"""
    output = run_nft_command(f"nft list table {family} {table_name} -j")
    try:
        data = json.loads(output)
        if 'nftables' in data:
            chains = []
            for item in data['nftables']:
                if 'chain' in item:
                    chain = item['chain']
                    chains.append({
                        'name': chain.get('name'),
                        'table': table_name,
                        'family': family,
                        'handle': chain.get('handle'),
                        'type': chain.get('type'),
                        'hook': chain.get('hook'),
                        'prio': chain.get('prio')
                    })
            return chains
        return []
    except json.JSONDecodeError:
        return []

def get_nft_rules(table_name, family='ip'):
    """Get all rules in a specific table"""
    output = run_nft_command(f"nft list table {family} {table_name} -j")
    try:
        data = json.loads(output)
        if 'nftables' in data:
            rules = []
            for item in data['nftables']:
                if 'rule' in item:
                    rule = item['rule']
                    rules.append({
                        'table': rule.get('table'),
                        'chain': rule.get('chain'),
                        'family': family,
                        'expr': rule.get('expr', []),
                        'handle': rule.get('handle'),
                        'id': rule.get('id')
                    })
            return rules
        return []
    except json.JSONDecodeError:
        return []

@app.route('/')
def index():
    """Main page showing nftables overview"""
    tables = get_nft_tables()
    return render_template('index.html', tables=tables)

@app.route('/api/tables')
def api_tables():
    """API endpoint to get all tables"""
    tables = get_nft_tables()
    return jsonify(tables)

@app.route('/api/table/<family>/<name>')
def api_table_details(family, name):
    """API endpoint to get table details"""
    chains = get_nft_chains(name, family)
    rules = get_nft_rules(name, family)
    return jsonify({
        'chains': chains,
        'rules': rules
    })

@app.route('/api/rules/<family>/<table_name>')
def api_rules(family, table_name):
    """API endpoint to get rules for a specific table"""
    rules = get_nft_rules(table_name, family)
    return jsonify(rules)

@app.route('/api/add_rule', methods=['POST'])
def api_add_rule():
    """API endpoint to add a new rule"""
    data = request.json
    table = data.get('table', 'filter')
    chain = data.get('chain', 'input')
    rule = data.get('rule')
    
    if not rule:
        return jsonify({'error': 'Rule is required'}), 400
    
    cmd = f"nft add rule {table} {chain} {rule}"
    result = run_nft_command(cmd)
    
    if result.startswith('Error'):
        return jsonify({'error': result}), 400
    
    return jsonify({'success': True, 'message': 'Rule added successfully'})

@app.route('/api/delete_rule', methods=['POST'])
def api_delete_rule():
    """API endpoint to delete a rule by handle"""
    data = request.json
    table = data.get('table', 'filter')
    handle = data.get('handle')
    
    if not handle:
        return jsonify({'error': 'Handle is required'}), 400
    
    cmd = f"nft delete rule {table} handle {handle}"
    result = run_nft_command(cmd)
    
    if result.startswith('Error'):
        return jsonify({'error': result}), 400
    
    return jsonify({'success': True, 'message': 'Rule deleted successfully'})

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)