\# Sentinova ThreatLens



\*\*Cyber Threat Intelligence (CTI) Analysis Platform\*\*



Sentinova ThreatLens is a Python-based Cyber Threat Intelligence prototype designed to collect, validate, normalize, analyze, and prioritize Indicators of Compromise (IOCs).



The project combines synthetic sample indicators with threat intelligence data retrieved from the AlienVault OTX API. It calculates heuristic risk scores, assigns severity levels, generates CSV reports, and presents results through an interactive Streamlit dashboard.



\## Key Features



\- AlienVault OTX API integration.

\- IOC ingestion and normalization.

\- Support for IP addresses, domains, URLs, file hashes, and CVE identifiers.

\- IOC validation.

\- Duplicate indicator filtering.

\- Weighted risk scoring from 0 to 100.

\- Severity classification: Low, Medium, High, Critical.

\- CSV report generation.

\- Interactive Streamlit dashboard.

\- Filtering and searching indicators.

\- Automated unit testing with pytest.



\## Technology Stack



\- Python 3.12

\- Pandas

\- Pydantic

\- Requests

\- Python-dotenv

\- Streamlit

\- Plotly

\- Pytest

\- AlienVault OTX API

\- SQLite configuration support



\## Project Structure



```text

sentinova-threatlens/

├── app/

│   ├── analysis/

│   │   ├── analysis\_engine.py

│   │   ├── generate\_report.py

│   │   └── risk\_scoring.py

│   ├── api/

│   ├── core/

│   │   └── config.py

│   ├── feeds/

│   │   ├── otx\_client.py

│   │   └── ingest\_otx.py

│   ├── models/

│   │   └── ioc.py

│   └── services/

│       └── ioc\_validator.py

├── dashboard/

│   └── app.py

├── data/

│   ├── samples/

│   │   └── sample\_iocs.csv

│   └── otx\_indicators.csv

├── documentation/

│   └── PROJECT\_REPORT.md

├── exports/

├── reports/

│   └── ioc\_analysis\_report.csv

├── tests/

├── .env.example

├── .gitignore

└── README.md

```



\## Installation



\### 1. Clone the repository



```bash

git clone YOUR\_GITHUB\_REPOSITORY\_URL

cd sentinova-threatlens

```



\### 2. Create a virtual environment



```bash

python -m venv .venv

```



\### 3. Activate the environment



Windows PowerShell:



```powershell

.\\.venv\\Scripts\\Activate.ps1

```



\### 4. Install dependencies



```bash

pip install pandas pydantic requests python-dotenv streamlit plotly pytest sqlalchemy fastapi uvicorn

```



\### 5. Configure the API key



Create a `.env` file in the project root:



```env

OTX\_API\_KEY=OTX_API_KEY=6ab460c807a780d2c90ebb02b855508b9a4f3f5f8461fea6e0f2e5226b8f8b93


DEBUG=False

```



Obtain an API key from AlienVault OTX.



\*\*Security:\*\* Never upload `.env` or expose your API key publicly.



\## Running the Project



\### Fetch OTX threat intelligence



```bash

python -m app.feeds.otx\_client

```



\### Ingest and process OTX indicators



```bash

python -m app.feeds.ingest\_otx

```



\### Generate an analysis report



```bash

python -m app.analysis.generate\_report

```



\### Launch the dashboard



```bash

streamlit run dashboard/app.py

```



\### Run automated tests



```bash

python -m pytest -v

```



\## Risk Scoring Methodology



The prototype calculates a weighted risk score using four inputs:



| Factor | Weight |

|---|---:|

| Source reputation | 30% |

| IOC confidence | 30% |

| Recency | 20% |

| Internal sightings | 20% |



Severity classification:



| Risk Score | Severity |

|---|---|

| 0–24 | Low |

| 25–49 | Medium |

| 50–74 | High |

| 75–100 | Critical |



These scores are heuristic estimates for prioritization. They are not official threat verdicts from OTX.



\## Testing



The project includes automated tests for:



\- IOC validation.

\- Risk score calculations.

\- Severity classification.

\- IOC model validation.

\- Analysis engine output.



Latest verified test result: \*\*34 tests passed\*\*.



\## Data and Limitations



\- Sample IOC records are synthetic training data.

\- OTX indicators are retrieved from subscribed pulses.

\- The current ingestion process fetches page 1 of subscribed pulses.

\- Risk scoring uses prototype assumptions where additional reputation or internal telemetry is unavailable.

\- Feed updates are manually initiated.

\- The prototype does not perform malware execution or active response against production infrastructure.



\## Future Enhancements



\- Additional threat intelligence integrations.

\- STIX/TAXII support.

\- Database-backed IOC storage.

\- Scheduled feed ingestion.

\- Internal event correlation.

\- IOC relationship analysis.

\- User authentication and role-based access control.

\- Advanced alerting and reporting.



\## Project Information



\*\*Project:\*\* Sentinova ThreatLens

\*\*Domain:\*\* Cybersecurity

\*\*Category:\*\* Cyber Threat Intelligence

\*\*Language:\*\* Python
