\# SENTINOVA THREATLENS

\## Cyber Threat Intelligence Platform — Project Report



\### 1. Introduction



Sentinova ThreatLens is a Python-based Cyber Threat Intelligence (CTI) prototype developed to help analyze and prioritize Indicators of Compromise (IOCs).



Cyber threats frequently involve suspicious IP addresses, domains, URLs, file hashes, and known vulnerabilities. Security analysts need a structured way to collect and evaluate these indicators.



This project combines sample threat intelligence data and AlienVault OTX subscribed-pulse data to demonstrate an IOC analysis workflow.



\### 2. Project Objectives



\- Collect threat intelligence indicators.

\- Support multiple IOC types.

\- Validate and normalize indicators.

\- Remove duplicate indicators.

\- Calculate risk scores.

\- Classify indicators by severity.

\- Generate downloadable analysis reports.

\- Present results through an interactive dashboard.



\### 3. Technologies Used



| Technology | Purpose |

|---|---|

| Python | Main programming language |

| Pandas | Data processing |

| Pydantic | Data validation and models |

| Requests | API communication |

| Python-dotenv | Environment configuration |

| Streamlit | Dashboard |

| Plotly | Data visualization |

| Pytest | Automated testing |

| AlienVault OTX | Threat intelligence source |



\### 4. System Architecture



The implemented prototype follows this workflow:



1\. Retrieve subscribed threat intelligence pulses from AlienVault OTX.

2\. Extract available indicators.

3\. Normalize supported indicator types.

4\. Validate indicator values.

5\. Remove duplicate records.

6\. Calculate heuristic risk scores.

7\. Assign severity levels.

8\. Export processed indicators to CSV.

9\. Display results through the Streamlit dashboard.



\### 5. Supported IOC Types



\- IPv4 addresses.

\- Domains and hostnames.

\- URLs.

\- MD5, SHA1, and SHA256 hashes.

\- CVE identifiers.



\### 6. IOC Validation



The validation module checks whether indicators follow expected formats.



Examples include:

\- IP address validation using Python's `ipaddress` module.

\- Domain format validation.

\- URL parsing and validation.

\- Hash length and hexadecimal validation.

\- CVE identifier pattern validation.



Invalid indicators are excluded from analysis.



\### 7. Risk Scoring Methodology



The project uses a weighted scoring approach:



| Risk factor | Weight |

|---|---:|

| Source reputation | 30% |

| Confidence | 30% |

| Recency | 20% |

| Internal sightings | 20% |



The final score is between 0 and 100.



Severity levels:



| Score | Severity |

|---|---|

| 0–24 | Low |

| 25–49 | Medium |

| 50–74 | High |

| 75–100 | Critical |



The score is a prototype heuristic, not a confirmed maliciousness verdict.



\### 8. AlienVault OTX Integration



The OTX client retrieves subscribed threat intelligence pulses using an API key stored in the local `.env` file.



The ingestion module:

\- Extracts indicators from subscribed pulses.

\- Maps OTX indicator types into supported IOC categories.

\- Validates indicator formats.

\- Calculates estimated recency.

\- Removes duplicates.

\- Calculates risk scores.

\- Exports processed indicators to `data/otx\_indicators.csv`.



The current prototype processes the first subscribed-pulse page. Some scoring inputs use fallback assumptions when source data is unavailable.



\### 9. Dashboard



The Streamlit dashboard provides:

\- Total IOC count.

\- Severity metrics.

\- IOC type distribution.

\- Source distribution.

\- Severity and source filters.

\- IOC search.

\- Tabular indicator results.

\- CSV download functionality.



\### 10. Report Generation



The report-generation module produces:



`reports/ioc\_analysis\_report.csv`



The report includes IOC values, types, sources, confidence, risk scores, severity, and validation status.



\### 11. Testing and Validation



Automated tests were implemented using pytest.



The test suite covers:

\- IOC validator functionality.

\- Valid and invalid indicators.

\- Risk score calculations.

\- Severity boundaries.

\- Pydantic IOC model validation.

\- Analysis engine output.



\*\*Latest verified result: 34 tests passed.\*\*



\### 12. Security Considerations



\- API credentials are stored in `.env`.

\- `.env` is excluded from Git through `.gitignore`.

\- `.env.example` provides a configuration template.

\- Sample indicators are synthetic.

\- The prototype does not execute suspicious files.

\- The prototype does not perform active response against production systems.



\### 13. Current Limitations



\- Only AlienVault OTX is integrated as a live feed.

\- Ingestion is manually initiated.

\- Only the first subscribed-pulse page is currently processed.

\- Risk scores are heuristic estimates.

\- Internal sightings are not yet connected to a real SIEM or telemetry platform.

\- Full production authentication, role-based access, and scalable database services are not implemented.



\### 14. Future Scope



\- Integrate additional threat intelligence providers.

\- Implement scheduled ingestion.

\- Add STIX/TAXII support.

\- Introduce persistent database storage.

\- Correlate IOCs with internal security events.

\- Build IOC relationship graphs.

\- Add alert notifications.

\- Implement user roles and audit controls.



\### 15. Conclusion



Sentinova ThreatLens demonstrates a modular Cyber Threat Intelligence analysis workflow using Python.



The prototype successfully retrieves subscribed OTX indicators, validates and processes supported IOC types, calculates heuristic risk scores, generates CSV reports, and displays results through a dashboard.



Automated testing provides verification of the implemented validation, scoring, data-model, and analysis functionality.
