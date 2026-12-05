"""Makes a self-signed HTTPS certificate for local use:  python scripts/make_dev_cert.py

Writes certs/key.pem (private, never commit it) and certs/cert.pem. run.py uses them automatically.
The browser will warn that the certificate is self-signed; that is expected on a laptop.
For a real server use a certificate from a real authority (for example Let's Encrypt).
"""
import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

FOLDER = Path(__file__).resolve().parent.parent / "certs"


def main():
    """Make a private key and a self-signed certificate for localhost."""
    FOLDER.mkdir(exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    (FOLDER / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    (FOLDER / "cert.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    print("Created certs/cert.pem and certs/key.pem. Start with: python run.py  ->  https://127.0.0.1:8443")


if __name__ == "__main__":
    main()
