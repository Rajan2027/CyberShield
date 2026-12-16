from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)


def test_frontend_routes_and_docs():
    assert client.get('/').status_code == 200
    assert client.get('/app.js').status_code == 200
    assert client.get('/styles.css').status_code == 200
    assert client.get('/docs').status_code == 200
    assert client.get('/api/health').json()['status'] == 'ok'


def test_password_invalid_digest_is_422_and_strength_does_not_echo_secret():
    response = client.post('/api/password/strength', json={'password': 'secret-value'})
    assert response.status_code == 200
    assert 'password' not in response.json()
    assert client.post('/api/password/dictionary-attack', json={'digest': 'bad', 'algorithm': 'sha256', 'wordlist': ['x']}).status_code == 422


def test_crypto_demonstrations():
    assert client.post('/api/cryptolab/demo-padding-oracle', json={'message': 'hello'}).json()['recovered'] == 'hello'
    data = client.post('/api/cryptolab/demo-length-extension', json={'message': 'user=guest', 'suffix': '&admin=true', 'secret_length': 16})
    assert data.status_code == 200, data.text
    assert data.json()['verified'] is True


def test_ctf_challenge_detail_and_safe_download():
    listing = client.get('/api/ctf/challenges').json()
    assert listing['count'] == 8
    detail = client.get('/api/ctf/challenges/crypto1_layers')
    assert detail.status_code == 200
    assert detail.json()['readme']
    asset = detail.json()['assets'][0]
    downloaded = client.get(asset['download_url'])
    assert downloaded.status_code == 200
    assert len(downloaded.content) == asset['size_bytes']
    assert client.get('/api/ctf/challenges/../../README.md').status_code in (404, 422)


def test_vulnlab_is_disabled_and_routes_catalogued():
    data = client.get('/api/vulnlab/catalog').json()
    assert data['enabled'] is False
    assert len(data['challenges']) == 10
    assert data['challenges'][0]['path'] == '/challenges/sqli/login'


def test_crypto_scan_archive_processes_without_extracting(tmp_path):
    import io, zipfile
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, 'w') as zf:
        zf.writestr('project/demo.py', 'import hashlib\nhashlib.md5(b"demo")')
        zf.writestr('../outside.py', 'print("must not be extracted")')
        zf.writestr('notes.txt', 'not Python')
    response = client.post('/api/crypto-scan/archive', files={
        'file': ('project.zip', archive.getvalue(), 'application/zip')
    })
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['files_scanned'] == 1
    assert data['finding_count'] >= 1


def test_phishnet_and_trafficwatch_sample_uploads():
    from pathlib import Path
    vendor = Path(__file__).resolve().parents[1] / 'vendor'
    eml = (vendor / 'phishnet/samples/phishing_example.eml').read_bytes()
    phish = client.post('/api/phishnet/analyze', files={'file': ('sample.eml', eml, 'message/rfc822')})
    assert phish.status_code == 200, phish.text
    assert 'verdict' in phish.json() and 'indicators' in phish.json()

    pcap = (vendor / 'trafficwatch/samples/sample.pcap').read_bytes()
    traffic = client.post('/api/trafficwatch/analyze', files={'file': ('sample.pcap', pcap, 'application/vnd.tcpdump.pcap')})
    assert traffic.status_code == 200, traffic.text
    assert 'packet_count' in traffic.json() and 'alerts' in traffic.json()


def test_labeled_hash_file_format():
    import hashlib
    digest = hashlib.sha256(b'letmein').hexdigest()
    response = client.post('/api/password/multi-attack', files={
        'hash_file': ('targets.txt', f'alice:sha256:{digest}\n'.encode(), 'text/plain'),
        'wordlist_file': ('words.txt', b'admin\nletmein\n', 'text/plain'),
    }, data={'mode': 'dictionary'})
    assert response.status_code == 200, response.text
    assert response.json()['cracked']['alice'] == 'letmein'


# ------------------------------------------------------------- pasted email source (Gmail "Show original")
def _sample_eml(name='phishing_example.eml'):
    from pathlib import Path
    return (Path(__file__).resolve().parents[1] / 'vendor/phishnet/samples' / name).read_text(encoding='utf-8')


def test_pasted_email_gives_same_result_as_the_uploaded_file():
    text = _sample_eml()
    uploaded = client.post('/api/phishnet/analyze', files={'file': ('s.eml', text.encode(), 'message/rfc822')}).json()
    pasted = client.post('/api/phishnet/analyze-text', json={'raw': text})
    assert pasted.status_code == 200, pasted.text
    assert pasted.json()['verdict'] == uploaded['verdict'] and pasted.json()['indicators'] == uploaded['indicators']


def test_pasted_email_with_windows_line_endings_and_leading_blank_lines():
    text = '\r\n\r\n' + _sample_eml().replace('\n', '\r\n')
    response = client.post('/api/phishnet/analyze-text', json={'raw': text})
    assert response.status_code == 200, response.text
    assert 'indicators' in response.json()


def test_pasted_email_rejects_empty_non_email_wrong_type_and_oversize():
    assert client.post('/api/phishnet/analyze-text', json={'raw': '   '}).status_code == 400
    assert client.post('/api/phishnet/analyze-text', json={}).status_code == 400
    assert client.post('/api/phishnet/analyze-text', json={'raw': 12345}).status_code == 400
    not_email = client.post('/api/phishnet/analyze-text', json={'raw': 'hello, this is just a sentence'})
    assert not_email.status_code == 400 and 'headers' in not_email.text
    assert client.post('/api/phishnet/analyze-text', json={'raw': 'From: a@b.test\n' + 'x' * (5 * 1024 * 1024 + 1)}).status_code == 400


def test_pasted_email_leaves_no_temporary_file_behind():
    import tempfile
    from pathlib import Path
    before = set(Path(tempfile.gettempdir()).glob('*.eml'))
    client.post('/api/phishnet/analyze-text', json={'raw': _sample_eml()})
    assert set(Path(tempfile.gettempdir()).glob('*.eml')) == before
