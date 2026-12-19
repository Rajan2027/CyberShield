from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)

def test_health_and_dashboard():
    assert client.get('/api/health').status_code == 200
    data = client.get('/api/dashboard').json()
    assert len(data['modules']) == 11

def test_password_and_crypto_endpoints():
    assert client.post('/api/password/strength', json={'password':'sample-password-2026'}).status_code == 200
    assert client.post('/api/password/hash', json={'password':'hello','algorithm':'sha256'}).status_code == 200
    result = client.post('/api/cryptolab/classical', json={'text':'hello','cipher':'caesar','operation':'encrypt','shift':3})
    assert result.json()['result'] == 'khoor'

def test_crypto_scanner_endpoint():
    result = client.post('/api/crypto-scan', json={'source':'import hashlib\nh = hashlib.md5(b"x")','filename':'demo.py'})
    assert result.status_code == 200
    assert result.json()['finding_count'] >= 1

def test_multi_target_offline_hash_audit():
    import hashlib
    digest = hashlib.sha256(b'admin').hexdigest()
    response = client.post('/api/password/multi-attack', files={
        'hash_file': ('practice.hashes', f'sha256:{digest}\n'.encode(), 'text/plain'),
        'wordlist_file': ('words.txt', b'guest\nadmin\n', 'text/plain'),
    }, data={'mode': 'dictionary'})
    assert response.status_code == 200
    data = response.json()
    assert data['cracked_count'] == 1
    assert data['cracked']['1'] == 'admin'

def test_multi_file_crypto_scanner():
    response = client.post('/api/crypto-scan/files', files=[
        ('files', ('one.py', b'import hashlib\nhashlib.md5(b"x")', 'text/x-python')),
        ('files', ('two.py', b'import random\ntoken = random.randint(1, 99)', 'text/x-python')),
    ])
    assert response.status_code == 200
    assert response.json()['file_count'] == 2
    assert response.json()['finding_count'] >= 1

def test_bounded_batch_network_scan_loopback():
    response = client.post('/api/netscan/batch', json={
        'hosts': ['127.0.0.1', 'localhost'],
        'ports': '1',
        'authorized': False,
    })
    assert response.status_code == 200
    assert response.json()['target_count'] == 2

def test_multi_target_bounded_bruteforce():
    import hashlib
    digest = hashlib.sha256(b'a').hexdigest()
    response = client.post('/api/password/multi-attack', files={
        'hash_file': ('practice.hashes', f'sha256:{digest}\n'.encode(), 'text/plain'),
    }, data={'mode': 'brute', 'charset_name': 'lower', 'min_len': '1', 'max_len': '1'})
    assert response.status_code == 200
    data = response.json()
    assert data['cracked_count'] == 1
    assert data['cracked']['1'] == 'a'


def test_crypto_scanner_rule_catalog():
    response = client.get('/api/crypto-scan/rules')
    assert response.status_code == 200
    data = response.json()
    assert data['count'] >= 8
    assert any(rule['id'] == 'weak-hash' for rule in data['rules'])


def test_network_scanner_accepts_top_port_preset():
    response = client.post('/api/netscan', json={
        'host': '127.0.0.1', 'ports': 'top', 'authorized': False,
        'timeout': 0.2, 'workers': 96, 'grab_banners': False,
    })
    assert response.status_code == 200, response.text
    assert response.json()['scanned_ports'] >= 30


def test_vulnlab_catalog_uses_real_challenge_routes():
    response = client.get('/api/vulnlab/catalog')
    assert response.status_code == 200
    challenges = {item['id']: item['path'] for item in response.json()['challenges']}
    assert challenges['sqli'] == '/challenges/sqli/login'
    assert challenges['command-injection'] == '/challenges/cmdi/ping'
    assert challenges['path-traversal'] == '/challenges/traversal/report'
    assert challenges['auth-bypass'] == '/challenges/authbypass/login'


def test_combined_logsift_report_handles_auth_and_web_timestamps():
    from pathlib import Path
    vendor = Path(__file__).resolve().parents[1] / 'vendor'
    response = client.post('/api/logsift/report', files={
        'auth_file': ('auth.log', (vendor / 'logsift/samples/auth.log').read_bytes(), 'text/plain'),
        'web_file': ('access.log', (vendor / 'logsift/samples/access.log').read_bytes(), 'text/plain'),
    }, data={'year': '2026'})
    assert response.status_code == 200, response.text
    assert 'event_counts' in response.json()
