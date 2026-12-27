
# AI Phishing URL Detection Desktop App

Desktop application for classifying phishing URLs using machine learning models, built as a B.Eng. thesis project in Computer Engineering & Cybersecurity (Vistula University).

## Overview
- **Goal:** Detect potentially malicious/phishing URLs locally via a desktop interface.
- **Persistence:** Stores scan history locally in SQLite (initialized automatically on first run; local `.db` files are excluded from version control).
- **Workflow:** Feature extraction -> ML inference -> desktop GUI result display & history logging.

## Tech Stack
- **Language:** Python
- **GUI:** Tkinter
- **ML & Data:** Scikit-Learn, XGBoost, Joblib
- **Storage:** SQLite3

## Project Structure
```text
phishing_ai_diploma_project/
├── enhanced_desktop_app.py   # Main desktop application entry point
├── src/                      # Feature extraction, training, and inference modules
├── models/                   # Serialized ML models (.joblib / .pkl)
├── data/                     # Sample/reference datasets (if small and non-sensitive)
├── requirements.txt          # Python dependencies
└── README.md
