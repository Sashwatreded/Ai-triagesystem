# AI-Powered Security Triage System

A comprehensive security log analysis and threat detection system using machine learning for automated triage and incident response.

## Project Overview

This system provides automated security log analysis, threat detection, severity classification, and incident correlation using advanced ML techniques including Random Forest and Isolation Forest algorithms.

## Features

- **Log Ingestion**: Supports Windows, Linux, Firewall, and various security logs
- **ML-Based Threat Detection**: Random Forest + Isolation Forest for anomaly detection
- **Severity Classification**: Automatic severity assessment (Low, Medium, High, Critical)
- **Alert Correlation**: Intelligent grouping of related security events
- **Threat Intelligence Integration**: External TI feed integration capability
- **Real-time Dashboard**: Web-based UI for monitoring and analysis
- **RESTful API**: Complete API for system integration

## Project Structure

```
security-triage-system/
├── backend/
│   ├── api/
│   ├── models/
│   ├── preprocessing/
│   ├── ml/
│   └── utils/
├── frontend/
├── database/
├── datasets/
├── docs/
├── tests/
└── config/
```

## Installation

See [INSTALLATION.md](INSTALLATION.md) for detailed setup instructions.

## Quick Start

1. Install dependencies: `pip install -r requirements.txt`
2. Start backend: `python backend/main.py`
3. Start frontend: `streamlit run frontend/app.py`
4. Access dashboard: http://localhost:8501

## Documentation

Complete project documentation available in `docs/` directory.

## License

This project is for educational and research purposes.

