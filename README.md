# Lara Cyber Security Project

## Phishing Email Detection System with Machine Learning

This project is a Python-based phishing email detection system. It analyzes email content and predicts whether an email is **phishing** or **legitimate**.

## Main Features

- Email text preprocessing
- TF-IDF text vectorization
- Random Forest machine learning classifier
- Handcrafted cybersecurity features
- URL and suspicious keyword analysis
- SQLite database integration
- Analysis result storage
- Phishing attempt tracking
- CLI commands for training, analysis, report, and history
- Confusion matrix and metrics chart generation

## Project Structure

```text
LaraCyberSecurityProject_Updated/
|
├── data/
│   ├── __init__.py
│   └── training_data.py
├── models/
├── outputs/
├── sample_emails/
├── database.py
├── feature_extractor.py
├── preprocessor.py
├── model.py
├── reporter.py
├── visualizer.py
├── main.py
├── requirements.txt
├── HOW_TO_USE.md
└── README.md
```

## Quick Start

```bash
pip install -r requirements.txt
python main.py train --plots
python main.py analyze --file sample_emails/phishing_bank.txt
python main.py report
python main.py history
```

## Educational Purpose

This system is created for a cybersecurity course project. It demonstrates how machine learning and rule-based security indicators can be combined to detect suspicious email content.

## Limitations

The dataset is small and educational. Real-world phishing detection would require a much larger dataset, continuous model updates, and integration with email security infrastructure.
