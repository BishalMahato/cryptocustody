"""
hybrid_encryptor.py - Hybrid Encryption (AES-256-GCM + RSA)
"""

import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend

from models import EncryptedPackage, DigitalCertificate


class HybridEncryptor:
    """Hybrid encryption using AES-256-GCM + RSA-OAEP."""

    @staticmethod
    def encrypt(plaintext: bytes, recipient_public_key_pem: bytes,
                recipient_certificate: DigitalCertificate) -> EncryptedPackage:
        """Encrypt using hybrid encryption."""
        aes_key = os.urandom(32)
        iv = os.urandom(12)
        nonce = secrets.token_bytes(16)

        aesgcm = AESGCM(aes_key)
        encrypted_data = aesgcm.encrypt(iv, plaintext, None)

        public_key = serialization.load_pem_public_key(
            recipient_public_key_pem, backend=default_backend()
        )
        encrypted_aes_key = public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return EncryptedPackage(
            encrypted_data=encrypted_data,
            encrypted_aes_key=encrypted_aes_key,
            iv=iv,
            nonce=nonce,
            recipient_certificate=recipient_certificate
        )

    @staticmethod
    def decrypt(package: EncryptedPackage, recipient_private_key_pem: bytes) -> bytes:
        """Decrypt hybrid-encrypted data."""
        private_key = serialization.load_pem_private_key(
            recipient_private_key_pem, password=None, backend=default_backend()
        )
        aes_key = private_key.decrypt(
            package.encrypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        aesgcm = AESGCM(aes_key)
        plaintext = aesgcm.decrypt(package.iv, package.encrypted_data, None)
        return plaintext