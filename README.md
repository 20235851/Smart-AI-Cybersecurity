# Device Security Analyzer

## Dashboard
- Connect Device: Windows device name, Windows detection, and ADB connection state.
- Dataset-Based Pattern Analysis: loads the supplied CSV, trains/evaluates the Random Forest classifier, and displays category distribution and test accuracy.

## Dataset interpretation
The CSV contains 50,000 synthetic feature rows and rule-generated category labels. The model classifies those categories (obvious, repetition-heavy, less-obvious). It does not contain real PINs/passwords or information read from the connected device.

The dashboard does not produce, rank, or test candidate credentials. It presents category-level educational analysis only; model accuracy measures agreement with artificial dataset labels, not real-world password recovery.

## Run on Windows
Activate the project's virtual environment, install requirements if needed, then:
```powershell
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000


## Generated Password Examples
The dashboard includes three fixed synthetic passphrase examples for classroom demonstrations. They are generic educational strings only: they are not PIN candidates, are not derived from the connected device or dataset, and must not be used to attempt device access.


## Possible Password Patterns
The dashboard samples three different synthetic feature rows from the CSV each time **Refresh patterns** is clicked. It displays the pattern category and feature values (length, unique/repeated digits, sequence flags, and related attributes). It does not construct PIN/password strings or provide candidates to try on a device.
