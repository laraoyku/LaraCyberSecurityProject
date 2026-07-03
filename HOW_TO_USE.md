# How to Use the Phishing Email Detection System

## 1. Install Requirements

Open the project in PyCharm, open the Terminal, and run:

```bash
pip install -r requirements.txt
```

## 2. Train the Model

```bash
python main.py train --plots
```

This trains the machine learning model and saves it into:

```text
models/phishing_detector.pkl
```

It also creates two charts in the `outputs` folder:

```text
outputs/confusion_matrix.png
outputs/model_metrics.png
```

## 3. Analyze an Email From Text

```bash
python main.py analyze --text "Urgent! Your bank account is locked. Click here to verify your password now."
```

## 4. Analyze an Email From a File

```bash
python main.py analyze --file sample_emails/phishing_bank.txt
```

or

```bash
python main.py analyze --file sample_emails/legitimate_university.txt
```

## 5. Show Statistics

```bash
python main.py report
```

## 6. Show Analysis History

```bash
python main.py history
```

## Notes

This project is educational. The dataset is intentionally small enough to be easy to understand, but the program is structured like a real cybersecurity tool:

- text preprocessing
- TF-IDF vectorization
- machine learning classification
- additional handcrafted security features
- SQLite database storage
- analysis history
- reporting
- basic visualizations
