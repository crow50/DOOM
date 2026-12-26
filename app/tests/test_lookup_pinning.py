"""The lookup connects to the address it validated, not to whatever DNS says next (CONTROL-1.3.6)."""

from __future__ import annotations

import datetime
import http.server
import socket
import ssl
import threading
from unittest import mock

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from doom.security import lookup
from doom.security.lookup import LookupUnavailable, _pinned_session, lookup_barcode


def _certificate(tmp_path, name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(cert_path), str(key_path)


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def tls_server(tmp_path):
    """A local HTTPS server whose certificate names provider.test."""
    started = []

    def start(cert_name):
        cert, key = _certificate(tmp_path, cert_name)
        server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        started.append(server)
        return server.server_address[1], cert

    yield start
    for server in started:
        server.shutdown()
        server.server_close()


def test_it_connects_to_the_pinned_address_and_never_resolves_the_name(tls_server):
    port, cert = tls_server("provider.test")
    real = socket.getaddrinfo

    def refuse_the_name(host, *args, **kwargs):
        if host == "provider.test":
            raise AssertionError("the transport resolved the provider's name a second time")
        return real(host, *args, **kwargs)

    with mock.patch("socket.getaddrinfo", side_effect=refuse_the_name):
        response = _pinned_session("127.0.0.1").get(
            f"https://provider.test:{port}/", verify=cert, timeout=5,
            headers={"Host": f"provider.test:{port}"},
        )
    assert response.status_code == 200 and response.json() == {"ok": True}


def test_the_certificate_is_still_checked_against_the_providers_name(tls_server):
    port, cert = tls_server("someone-else.test")
    with pytest.raises(requests.exceptions.SSLError):
        _pinned_session("127.0.0.1").get(f"https://provider.test:{port}/", verify=cert, timeout=5)


def test_a_changing_dns_answer_does_not_change_where_it_connects():
    """The first answer is validated and pinned; a later answer is never asked for."""
    answers = iter([
        [(2, 1, 6, "", ("104.18.32.1", 443))],
        [(2, 1, 6, "", ("169.254.169.254", 443))],     # what a rebinding attacker would serve next
    ])
    dialled = []

    def fake_connection(address, *args, **kwargs):
        dialled.append(address)
        raise OSError("stop here")

    with mock.patch("doom.security.lookup.socket.getaddrinfo", side_effect=lambda *a, **k: next(answers)), \
         mock.patch("urllib3.connection.connection.create_connection", side_effect=fake_connection):
        with pytest.raises(LookupUnavailable):
            lookup_barcode("4006381333931", "openfoodfacts")
    assert dialled and all(host == "104.18.32.1" for host, _port in dialled)


@pytest.mark.parametrize("address", ["104.18.32.1", "2606:4700:4700::1111"])
def test_ipv4_and_ipv6_addresses_are_pinned_while_the_host_stays_the_name(address):
    adapter = _pinned_session(address).get_adapter("https://provider.test/")
    pool = adapter.poolmanager.connection_from_url("https://provider.test/")
    connection = pool.ConnectionCls(host="provider.test", port=443)
    assert connection._dns_host == address
    assert connection.server_hostname == "provider.test"


def test_no_proxy_from_the_environment_can_take_over_the_connection(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    assert _pinned_session("104.18.32.1").trust_env is False


def test_a_redirect_is_still_refused_with_the_pinned_transport():
    response = mock.Mock(status_code=302, is_redirect=True)
    response.close = mock.Mock()
    with mock.patch("doom.security.lookup._assert_public_address", return_value=["104.18.32.1"]), \
         mock.patch("doom.security.lookup._pinned_session") as session:
        session.return_value.get.return_value = response
        with pytest.raises(LookupUnavailable, match="redirect"):
            lookup_barcode("4006381333931", "openfoodfacts")
    session.assert_called_once_with("104.18.32.1")
    assert session.return_value.get.call_args.kwargs["headers"]["Host"] == "world.openfoodfacts.org"
    assert session.return_value.get.call_args.kwargs["allow_redirects"] is False
