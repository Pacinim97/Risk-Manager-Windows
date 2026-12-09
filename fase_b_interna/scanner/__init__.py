"""File numerati per ordine (es. 1-nvd_client.py): vedi core/__init__.py, registra_numerati()."""
from pathlib import Path

from core import registra_numerati

registra_numerati(__name__, Path(__file__).parent)
