"""
key_manager.py - Secure Key Storage with HSM Simulation
"""

import os
from pathlib import Path
from typing import Tuple, Optional
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography import x509
from cryptography.hazmat.backends import default_backend

from models import KeyPair, DigitalCertificate


class HSM:
    """Simulated Hardware Security Module for secure key operations."""
    
    def __init__(self):
        self._secure_storage = {}
    
    def store_key(self, key_id: str, key_data: bytes, password: str):
        """Store key in simulated HSM (encrypted)."""
        self._secure_storage[key_id] = {
            'data': key_data,
            'password_hash': password
        }
    
    def retrieve_key(self, key_id: str, password: str) -> Optional[bytes]:
        """Retrieve key from HSM after authentication."""
        if key_id in self._secure_storage:
            if self._secure_storage[key_id]['password_hash'] == password:
                return self._secure_storage[key_id]['data']
        return None


class KeyManager:
    """Manages secure storage using PKCS#12 and HSM simulation."""

    def __init__(self, keystore_dir: str = "keystores"):
        self.keystore_dir = Path(keystore_dir)
        self.keystore_dir.mkdir(parents=True, exist_ok=True)
        self.hsm = HSM()

    def save_to_pkcs12(self, key_pair: KeyPair, certificate: DigitalCertificate,
                       password: str, filename: Optional[str] = None) -> str:
        """Save to PKCS#12 keystore."""
        private_key = serialization.load_pem_private_key(
            key_pair.private_key_pem, password=None, backend=default_backend()
        )
        cert = x509.load_pem_x509_certificate(
            certificate.certificate_pem, backend=default_backend()
        )

        p12_data = pkcs12.serialize_key_and_certificates(
            name=certificate.subject_name.encode('utf-8'),
            key=private_key,
            cert=cert,
            cas=None,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode('utf-8'))
        )

        if filename is None:
            filename = f"{certificate.subject_name}.p12"

        filepath = self.keystore_dir / filename
        filepath.write_bytes(p12_data)
        
        self.hsm.store_key(certificate.subject_name, p12_data, password)
        
        return str(filepath)

    def load_from_pkcs12(self, filepath: str, password: str) -> Tuple[bytes, bytes]:
        """Load from PKCS#12 keystore."""
        p12_data = Path(filepath).read_bytes()

        private_key, cert, _ = pkcs12.load_key_and_certificates(
            p12_data, password.encode('utf-8'), backend=default_backend()
        )

        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)

        return private_key_pem, cert_pem