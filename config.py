"""
config.py - Application Configuration
"""

import os
from pathlib import Path

class Config:
    """Base configuration."""
    BASE_DIR = Path(__file__).parent
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-secret-key-change-in-production'
    
    # Directories
    KEYSTORE_DIR = BASE_DIR / 'keystores'
    UPLOAD_DIR = BASE_DIR / 'uploads'
    
    # Create directories if they don't exist
    KEYSTORE_DIR.mkdir(exist_ok=True)
    UPLOAD_DIR.mkdir(exist_ok=True)
    
    # Session configuration
    PERMANENT_SESSION_LIFETIME = 1800  # 30 minutes
    
    # CA Configuration
    CA_NAME = "CryptoCustody Forensic CA"
    CA_ORGANIZATION = "CryptoCustody"
    CA_COUNTRY = "UK"