"""Tests for the Caddy access log parser, using lines captured from real requests."""

from shared.access_log import CONNECTION_ABORTED_STATUS, parse_access_log

# A request that arrived through cloudflared, which Caddy trusts.
TUNNEL_REQUEST = '{"level":"info","ts":1797473925.064694,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"172.19.0.9","remote_port":"56702","client_ip":"198.51.100.10","proto":"HTTP/1.1","method":"GET","host":"copyparty.greglinscheid.com","uri":"/","headers":{"User-Agent":["trusted-test"],"Accept":["*/*"],"Cf-Connecting-Ip":["198.51.100.10"],"Cf-Ipcountry":["ZZ"],"Cf-Ray":["a6b2714d1d0269a4-LAX"],"X-Forwarded-For":["198.51.100.10"]}},"bytes_read":0,"user_id":"","duration":0.00592725,"size":2281,"status":200}'

# A request Caddy answered with `abort`, from a peer it does not trust.
ABORTED_UNTRUSTED_REQUEST = '{"level":"info","ts":1797473866.7436004,"logger":"http.log.access.log3","msg":"handled request","request":{"remote_ip":"172.105.179.230","remote_port":"34807","client_ip":"172.105.179.230","proto":"HTTP/1.1","method":"GET","host":"nope.example.com","uri":"/robots.txt","headers":{"User-Agent":["Mozilla/5.0 (Macintosh) parity-test"],"Accept":["*/*"],"Cf-Connecting-Ip":["203.0.113.7"],"Cf-Ipcountry":["ZZ"],"Cf-Ray":["parity-test"]}},"bytes_read":0,"user_id":"","duration":0,"size":0,"status":0}'

TAILNET_REQUEST = '{"level":"info","ts":1797473925.3044548,"logger":"http.log.access.log6","msg":"handled request","request":{"remote_ip":"100.88.47.6","remote_port":"62031","client_ip":"100.88.47.6","proto":"HTTP/1.1","method":"GET","host":"greg-zone:9006","uri":"/api/health","headers":{"User-Agent":["curl/8.7.1"],"Accept":["*/*"]}},"bytes_read":0,"user_id":"","duration":0.002044375,"size":101,"status":200,"port":9006}'

CADDY_RUNTIME_MESSAGE = '{"level":"warn","ts":1797473845.9440894,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":9008"}'


def test_tunnel_request_reports_the_real_client_and_cloudflare_headers():
    fields = parse_access_log(TUNNEL_REQUEST)

    assert fields["client_ip"] == "198.51.100.10"
    assert fields["remote_addr"] == "172.19.0.9"
    assert fields["cf_country"] == "ZZ"
    assert fields["cf_ray"] == "a6b2714d1d0269a4-LAX"
    assert fields["status"] == "200"
    assert fields["http_user_agent"] == "trusted-test"
    assert fields["formatted_time"] == "2026-12-17 02:18:45 UTC"


def test_aborted_connection_has_the_aborted_status():
    fields = parse_access_log(ABORTED_UNTRUSTED_REQUEST)

    assert fields["status"] == CONNECTION_ABORTED_STATUS


def test_cloudflare_headers_from_an_untrusted_peer_are_ignored():
    fields = parse_access_log(ABORTED_UNTRUSTED_REQUEST)

    assert fields["client_ip"] == "172.105.179.230"
    assert fields["cf_country"] == ""
    assert fields["cf_ray"] == "-"


def test_tailnet_request_carries_the_listener_port():
    fields = parse_access_log(TAILNET_REQUEST)

    assert fields["port"] == "9006"


def test_port_falls_back_to_the_host_header_when_caddy_omits_it():
    cut_off_stream = TAILNET_REQUEST.replace(',"port":9006', "")

    assert parse_access_log(cut_off_stream)["port"] == "9006"


def test_lines_that_are_not_access_log_entries_are_skipped():
    assert parse_access_log(CADDY_RUNTIME_MESSAGE) is None
    assert parse_access_log("not json at all") is None
