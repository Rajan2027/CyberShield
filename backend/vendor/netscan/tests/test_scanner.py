from netscan.scanner import scan


def test_closed_port_reports_not_open(free_port):
    result = scan("127.0.0.1", "127.0.0.1", [free_port], timeout=0.3)
    assert result.open_ports == []
    assert result.ports[0].open is False


def test_open_plain_banner_port_captures_first_line(plain_banner_server):
    result = scan("127.0.0.1", "127.0.0.1", [plain_banner_server], timeout=0.5)
    assert len(result.open_ports) == 1
    p = result.open_ports[0]
    assert p.open is True
    assert p.banner == "SSH-2.0-FakeServer_1.0"  # only the first line, not "extra line"


def test_http_banner_keeps_full_head_including_server_header(http_like_server):
    import netscan.scanner as scanner_mod
    scanner_mod.HTTP_PORTS.add(http_like_server)
    try:
        result = scan("127.0.0.1", "127.0.0.1", [http_like_server], timeout=0.5)
    finally:
        scanner_mod.HTTP_PORTS.discard(http_like_server)
    banner = result.open_ports[0].banner
    assert "200 OK" in banner
    assert "Server: TotallyRealServer/9.9" in banner  # proves headers, not just the status line, are kept


def test_scan_without_banner_grabbing_leaves_banner_none(plain_banner_server):
    result = scan("127.0.0.1", "127.0.0.1", [plain_banner_server], timeout=0.5, grab_banners=False)
    assert result.open_ports[0].banner is None


def test_multiple_ports_mixed_open_and_closed(plain_banner_server, free_port):
    result = scan("127.0.0.1", "127.0.0.1", [plain_banner_server, free_port], timeout=0.3)
    by_port = {p.port: p.open for p in result.ports}
    assert by_port[plain_banner_server] is True
    assert by_port[free_port] is False


def test_progress_callback_fires_for_every_port(plain_banner_server, free_port):
    calls = []
    scan("127.0.0.1", "127.0.0.1", [plain_banner_server, free_port], timeout=0.3,
         on_progress=lambda done, total: calls.append((done, total)))
    assert len(calls) == 2
    assert calls[-1] == (2, 2)


def test_results_are_sorted_by_port_regardless_of_completion_order():
    ports = [9, 3, 7, 1, 5]  # unlikely to be listening; order of completion is unpredictable
    result = scan("127.0.0.1", "127.0.0.1", ports, timeout=0.1, max_workers=5)
    assert [p.port for p in result.ports] == sorted(ports)
