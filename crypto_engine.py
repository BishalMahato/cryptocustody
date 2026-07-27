"""
crypto_engine.py - Core Cryptographic Operations
"""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Tuple

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

from models import KeyPair, DigitalCertificate, SignedDocument, CertificateRevocationList


class CryptoEngine:
    """Core cryptographic engine for PKI operations."""

    def __init__(self, ca_name: str = "CryptoCustody Forensic CA"):
        self.ca_name_str = ca_name
        self.ca_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, ca_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CryptoCustody"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "UK"),
        ])

        self.ca_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend()
        )

        self.crl = CertificateRevocationList()
        self._serial_counter = 1
        self._used_nonces = set()

    def generate_user_keypair(self, key_size: int = 2048) -> KeyPair:
        """Generate an RSA key pair for a user."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        return KeyPair(private_key_pem=private_pem, public_key_pem=public_pem, key_size=key_size)

    def issue_certificate(self, username: str, public_key_pem: bytes, validity_days: int = 365) -> DigitalCertificate:
        """Issue an X.509 digital certificate."""
        public_key = serialization.load_pem_public_key(public_key_pem, backend=default_backend())

        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, username),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CryptoCustody User"),
        ])

        now = datetime.now(timezone.utc)

        cert_builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca_name)
            .public_key(public_key)
            .serial_number(self._serial_counter)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        )

        certificate = cert_builder.sign(
            private_key=self.ca_private_key,
            algorithm=hashes.SHA256(),
            backend=default_backend()
        )

        cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
        serial = self._serial_counter
        self._serial_counter += 1

        return DigitalCertificate(
            subject_name=username,
            issuer_name=self.ca_name_str,
            serial_number=serial,
            public_key_pem=public_key_pem,
            certificate_pem=cert_pem,
            not_valid_before=now,
            not_valid_after=now + timedelta(days=validity_days),
            is_revoked=False
        )

    def sign_document(self, document_content: bytes, filename: str,
                      private_key_pem: bytes, certificate: DigitalCertificate) -> SignedDocument:
        """Create a digital signature - SIMPLIFIED VERSION."""
        if self.crl.is_revoked(certificate.serial_number):
            raise ValueError("Cannot sign with a revoked certificate")

        nonce = secrets.token_bytes(16)
        
        # Load private key
        private_key = serialization.load_pem_private_key(
            private_key_pem, password=None, backend=default_backend()
        )

        # CRITICAL FIX: Hash ONLY the document content
        doc_hash = hashlib.sha256(document_content).digest()

        # Sign the hash
        signature = private_key.sign(
            doc_hash, padding.PKCS1v15(), hashes.SHA256()
        )

        return SignedDocument(
            filename=filename,
            original_hash=doc_hash,
            digital_signature=signature,
            signer_certificate=certificate,
            signing_timestamp=datetime.now(timezone.utc),
            nonce=nonce
        )

    def verify_document(self, document_content: bytes, signed_doc: SignedDocument) -> Tuple[bool, str]:
        """Verify a digital signature."""
        # Step 1: Check certificate revocation
        if self.crl.is_revoked(signed_doc.signer_certificate.serial_number):
            return False, "FAILED: Certificate REVOKED"

        # Step 2: Check certificate validity
        if not signed_doc.signer_certificate.is_valid():
            return False, "FAILED: Certificate expired"

        # Step 3: Check for replay attack (nonce reuse)
        nonce_hex = signed_doc.nonce.hex()
        if nonce_hex in self._used_nonces:
            return False, "FAILED: REPLAY ATTACK detected"

        # Step 4: Verify certificate was issued by trusted CA
        try:
            cert = x509.load_pem_x509_certificate(
                signed_doc.signer_certificate.certificate_pem,
                backend=default_backend()
            )
            ca_public_key = self.ca_private_key.public_key()
            ca_public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm
            )
        except Exception as e:
            return False, f"FAILED: Invalid certificate - {str(e)}"

        # Step 5: Verify integrity - hash the document
        current_hash = hashlib.sha256(document_content).digest()

        if current_hash != signed_doc.original_hash:
            return False, "FAILED: Document TAMPERED"

        # Step 6: Verify digital signature
        try:
            public_key = serialization.load_pem_public_key(
                signed_doc.signer_certificate.public_key_pem,
                backend=default_backend()
            )
            public_key.verify(
                signed_doc.digital_signature,
                signed_doc.original_hash,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            self._used_nonces.add(nonce_hex)
            return True, "SUCCESS: Document authentic"
        except Exception as e:
            return False, f"FAILED: Invalid signature - {str(e)}"

    def revoke_certificate(self, serial_number: int):
        """Revoke a certificate."""
        self.crl.add_revocation(serial_number)