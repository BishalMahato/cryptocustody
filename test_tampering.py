"""
test_tampering.py - Demonstrates tampering detection
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto_engine import CryptoEngine

print("=" * 60)
print("ATTACK SIMULATION: Document Tampering")
print("=" * 60)

# Initialize engine
engine = CryptoEngine()

# Generate keys and certificate
print("\n[1] Generating user keys and certificate...")
key_pair = engine.generate_user_keypair(2048)
cert = engine.issue_certificate("Alice", key_pair.public_key_pem)
print(f"✓ Certificate issued (Serial: {cert.serial_number})")

# Sign original document
print("\n[2] Signing original document...")
original_doc = b"Payment amount: $1000"
signed = engine.sign_document(original_doc, "contract.txt", key_pair.private_key_pem, cert)
print(f"✓ Document signed: '{original_doc.decode()}'")

# Verify original document
print("\n[3] Verifying original document...")
success, msg = engine.verify_document(original_doc, signed)
print(f"✓ Verification: {msg}")

# Simulate attacker tampering
print("\n[4] ⚠️  ATTACKER MODIFIES DOCUMENT...")
tampered_doc = b"Payment amount: $9000"
print(f"⚠️  Tampered document: '{tampered_doc.decode()}'")

# Try to verify tampered document
print("\n[5] Verifying tampered document...")
success, msg = engine.verify_document(tampered_doc, signed)
if not success:
    print(f"✗ {msg}")
    print("\n✓✓✓ ATTACK PREVENTED! System detected tampering. ✓✓✓")
else:
    print(f"✗ SECURITY FAILURE: {msg}")

print("\n" + "=" * 60)