"""
conftest.py - Pytest Configuration
Adds the project root to Python path so tests can import modules.
"""

import sys
import os

# Add the project root directory to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))