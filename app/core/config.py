import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]

load_dotenv(BASE_DIR / ".env")

APP_NAME = "Sentinova ThreatLens"
APP_VERSION = "1.0.0"
DEBUG = os.getenv("DEBUG", "False").lower() == "true"

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{BASE_DIR / 'data' / 'threatlens.db'}"
)

THREAT_INTEL_SOURCES = [
    "AlienVault OTX",
    "AbuseIPDB",
    "URLhaus",
    "ThreatFox",
    "MalwareBazaar",
    "MITRE ATT&CK"
]

RISK_LEVELS = {
    "LOW": (0, 24),
    "MEDIUM": (25, 49),
    "HIGH": (50, 74),
    "CRITICAL": (75, 100)
}
