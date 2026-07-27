"""
models.py - User-Defined Data Structures for CryptoCustody
Implements custom classes instead of built-in types (assignment requirement).
"""

from dataclasses import dataclass, field
from typing import Optional, List
from datetime import datetime, timezone


@dataclass
class KeyPair:
    """Custom data structure for asymmetric key pairs."""
    private_key_pem: bytes
    public_key_pem: bytes
    key_size: int = 2048
    created_at: datetime = field(default_factory=datetime.now)

    def __post_init__(self):
        if not self.private_key_pem or not self.public_key_pem:
            raise ValueError("Key pair cannot have empty keys")


@dataclass
class DigitalCertificate:
    """Custom data structure representing an X.509 Digital Certificate."""
    subject_name: str
    issuer_name: str
    serial_number: int
    public_key_pem: bytes
    certificate_pem: bytes
    not_valid_before: datetime
    not_valid_after: datetime
    is_revoked: bool = False
    revocation_date: Optional[datetime] = None

    def is_valid(self) -> bool:
        """Check if certificate is currently valid."""
        now = datetime.now(timezone.utc)
        return (not self.is_revoked and
                self.not_valid_before <= now <= self.not_valid_after)

    def revoke(self):
        """Revoke this certificate."""
        self.is_revoked = True
        self.revocation_date = datetime.now(timezone.utc)


@dataclass
class SignedDocument:
    """Custom data structure for a digitally signed document."""
    filename: str
    original_hash: bytes
    digital_signature: bytes
    signer_certificate: DigitalCertificate
    signing_timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    nonce: bytes = field(default_factory=lambda: b'')


@dataclass
class EncryptedPackage:
    """Custom data structure for hybrid encrypted data."""
    encrypted_data: bytes
    encrypted_aes_key: bytes
    iv: bytes
    nonce: bytes
    recipient_certificate: DigitalCertificate
    encryption_timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class User:
    """Custom data structure representing a registered user."""
    username: str
    email: str
    key_pair: KeyPair
    certificate: DigitalCertificate
    registration_date: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    is_active: bool = True


@dataclass
class CertificateRevocationList:
    """Custom data structure for Certificate Revocation List."""
    revoked_serials: List[int] = field(default_factory=list)
    last_updated: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def add_revocation(self, serial_number: int):
        """Add a certificate serial number to the revocation list."""
        if serial_number not in self.revoked_serials:
            self.revoked_serials.append(serial_number)
            self.last_updated = datetime.now(timezone.utc)

    def is_revoked(self, serial_number: int) -> bool:
        """Check if a certificate serial number is revoked."""
        return serial_number in self.revoked_serials


@dataclass
class EphemeralKeyPair:
    """Custom data structure for forward secrecy (ephemeral keys)."""
    private_key_pem: bytes
    public_key_pem: bytes
    session_id: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: Optional[datetime] = None