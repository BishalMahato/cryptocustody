"""
test_crypto.py - Unit tests for cryptographic operations (DEBUG VERSION)
"""

import pytest
import sys
import os
import hashlib

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_engine import CryptoEngine
from models import KeyPair, DigitalCertificate


class TestCryptoEngine:
    def test_generate_keypair(self):
        engine = CryptoEngine()
        key_pair = engine.generate_user_keypair(2048)
        assert key_pair.private_key_pem is not None
        assert key_pair.public_key_pem is not None
    
    def test_issue_certificate(self):
        engine = CryptoEngine()
        key_pair = engine.generate_user_keypair()
        cert = engine.issue_certificate("TestUser", key_pair.public_key_pem)
        assert cert.subject_name == "TestUser"
        assert cert.serial_number > 0
    
    def test_sign_and_verify(self):
        engine = CryptoEngine()
        key_pair = engine.generate_user_keypair()
        cert = engine.issue_certificate("TestUser", key_pair.public_key_pem)
        
        doc = b"Test document"
        
        # Debug: Show the document hash before signing
        doc_hash_before = hashlib.sha256(doc).digest()
        print(f"\n[DEBUG] Document hash before signing: {doc_hash_before.hex()}")
        
        signed = engine.sign_document(doc, "test.txt", key_pair.private_key_pem, cert)
        
        # Debug: Show the stored hash
        print(f"[DEBUG] Stored hash in signed doc: {signed.original_hash.hex()}")
        
        # Debug: Show the document hash during verification
        doc_hash_during_verify = hashlib.sha256(doc).digest()
        print(f"[DEBUG] Document hash during verification: {doc_hash_during_verify.hex()}")
        
        # Debug: Compare hashes
        print(f"[DEBUG] Hashes match: {doc_hash_during_verify == signed.original_hash}")
        
        success, msg = engine.verify_document(doc, signed)
        print(f"\n[RESULT] Verification: success={success}, message={msg}")
        
        assert success is True, f"Verification failed: {msg}"


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])