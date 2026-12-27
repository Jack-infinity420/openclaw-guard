"""Renew the dedicated review endpoint's IP certificate using Caddy's existing LE account.

Run as caddy. No new accounts or credentials are transmitted to the application.
Set GUARD_REVIEW_IP to the public IP address of the review endpoint before running.
"""
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address
import os
from pathlib import Path
import tempfile

import josepy
from acme import challenges, client, messages
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec

DIR = Path("/var/lib/caddy/guard-tls")
ACCOUNT_ROOT = Path("/var/lib/caddy/.local/share/caddy/acme/acme-v02.api.letsencrypt.org-directory/users")
URL = "https://acme-v02.api.letsencrypt.org/directory"
PEM = ser.Encoding.PEM


def review_ip():
    raw = os.environ.get("GUARD_REVIEW_IP", "").strip()
    if not raw:
        raise SystemExit("GUARD_REVIEW_IP is not set; provide the review endpoint IP address")
    return ip_address(raw)


def atomic(target, data):
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as f:
        f.write(data)
    os.replace(f.name, target)


def main():
    os.umask(0o077)
    ip = review_ip()
    cert = DIR / "fullchain.pem"
    if cert.exists() and x509.load_pem_x509_certificate(cert.read_bytes()).not_valid_after_utc > (
            datetime.now(timezone.utc) + timedelta(days=3)):
        print("Certificate current")
        return
    account_key, = ACCOUNT_ROOT.glob("*/*.key")
    account = josepy.JWK.load(account_key.read_bytes())
    algorithm = josepy.RS256
    if isinstance(account, josepy.JWKEC):
        algorithm = {256: josepy.ES256, 384: josepy.ES384, 521: josepy.ES512}[account.key.key_size]
    net = client.ClientNetwork(account, alg=algorithm, user_agent="OpenClawGuard-ACME/1.0", timeout=30)
    ca = client.ClientV2(client.ClientV2.get_directory(URL, net), net)
    ca.query_registration(messages.RegistrationResource(body=messages.Registration()))
    private = DIR / "privkey.pem"
    if not private.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        atomic(private, key.private_bytes(PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    key = ser.load_pem_private_key(private.read_bytes(), password=None)
    request = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).add_extension(
        x509.SubjectAlternativeName([x509.IPAddress(ip)]), critical=True).sign(key, hashes.SHA256())
    order = ca.new_order(request.public_bytes(PEM), profile="shortlived")
    tokens = []
    try:
        for auth in order.authorizations:
            if auth.body.status == messages.STATUS_VALID:
                continue
            challenge = next(x for x in auth.body.challenges if isinstance(x.chall, challenges.HTTP01))
            response, validation = challenge.response_and_validation(account)
            path = DIR / "http/.well-known/acme-challenge" / challenge.chall.encode("token")
            atomic(path, validation.encode("ascii"))
            tokens.append(path)
            ca.answer_challenge(challenge, response)
        completed = ca.poll_and_finalize(order, deadline=datetime.now() + timedelta(seconds=110))
        chain = completed.fullchain_pem.encode()
        leaf = x509.load_pem_x509_certificate(chain)
        if ip not in leaf.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress):
            raise ValueError("unexpected certificate name")
        if leaf.public_key().public_numbers() != key.public_key().public_numbers():
            raise ValueError("unexpected certificate key")
        atomic(cert, chain)
        (DIR / "needs-reload").touch()
        print("Review certificate valid until", leaf.not_valid_after_utc)
    finally:
        for path in tokens:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
