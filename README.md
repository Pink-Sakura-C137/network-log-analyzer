# Automated Network Log Analyzer

A Python-based security utility designed to parse network/firewall logs, extract unique IP addresses, and automate threat intelligence lookups. 

## Features
* **Regex Parsing:** Efficiently scans unstructured log files to extract IPv4 addresses.
* **Threat Intelligence Integration:** Automates REST API calls to AbuseIPDB to retrieve real-time threat confidence scores.
* **Automated Reporting:** Utilizes Pandas to structure the threat data and output a clean CSV report for security analysts.

## Technologies Used
* Python 3
* Pandas (Data structuring and export)
* Requests (REST API integration)
* Regular Expressions (re)