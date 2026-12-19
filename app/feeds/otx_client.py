
import os
from pathlib import Path

import requests
from dotenv import load_dotenv

# Load the API key from the project's .env file
BASE_DIR = Path(__file__).resolve().parents[2]
load_dotenv(BASE_DIR / ".env")

OTX_API_KEY = os.getenv("OTX_API_KEY")
OTX_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"


def get_subscribed_pulses(page=1):
    """Fetch subscribed threat-intelligence pulses from OTX."""

    if not OTX_API_KEY:
        raise ValueError("OTX API key is missing. Check your .env file.")

    headers = {"X-OTX-API-KEY": OTX_API_KEY}

    response = requests.get(
        OTX_URL,
        headers=headers,
        params={"page": page},
        timeout=30
    )

    response.raise_for_status()
    return response.json()


if __name__ == "__main__":
    try:
        data = get_subscribed_pulses()

        pulses = data.get("results", [])

        print("OTX connection successful!")
        print(f"Pulses received: {len(pulses)}")

    except requests.exceptions.HTTPError as error:
        print(f"OTX returned an HTTP error: {error.response.status_code}")
    except requests.exceptions.RequestException:
        print("Could not connect to OTX. Check your internet connection.")
    except ValueError as error:
        print(error)
