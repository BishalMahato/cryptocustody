"""
forward_secrecy.py - Forward Secrecy Implementation
Ensures past communications remain secure even if long-term keys are compromised.
"""

import secrets
from datetime import datetime, timedelta
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend

from models import EphemeralKeyPair


class ForwardSecrecy:
    """Implements forward secrecy using ephemeral key pairs."""
    
    def __init__(self):
        self._active_sessions = {}
    
    def generate_ephemeral_keypair(self, session_id: str, validity_minutes: int = 30) -> EphemeralKeyPair:
        """Generate ephemeral key pair for a session."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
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
        
        now = datetime.now()
        ephemeral = EphemeralKeyPair(
            private_key_pem=private_pem,
            public_key_pem=public_pem,
            session_id=session_id,
            created_at=now,
            expires_at=now + timedelta(minutes=validity_minutes)
        )
        
        self._active_sessions[session_id] = ephemeral
        return ephemeral
    
    def get_ephemeral_public_key(self, session_id: str) -> bytes:
        """Get ephemeral public key for a session."""
        if session_id in self._active_sessions:
            return self._active_sessions[session_id].public_key_pem
        raise ValueError(f"Session {session_id} not found")
    
    def destroy_session(self, session_id: str):
        """Destroy ephemeral keys (forward secrecy - keys are deleted)."""
        if session_id in self._active_sessions:
            del self._active_sessions[session_id]
    
    def cleanup_expired_sessions(self):
        """Remove expired sessions."""
        now = datetime.now()
        expired = [sid for sid, ep in self._active_sessions.items() 
                   if ep.expires_at and ep.expires_at < now]
        for sid in expired:
            self.destroy_session(sid)