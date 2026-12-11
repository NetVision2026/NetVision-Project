# NETVISION: AI-Powered Network Behaviour Analytics and Anomaly Detection System

*Live Demo:* https://netvision-cid0.onrender.com

Demo login: demo / demo123 (view-only)

> Note: This runs on free hosting, so the first load may take up to 50 seconds.

## Features

- Anomaly detection using Isolation Forest
- Dashboard: protocol analysis, severity chart, network activity
- Analyse your own CSV, export results as CSV or PDF report (admin only)
- Model evaluation: Accuracy, Precision, Recall, F1
- Role-based login: admin (full access) and demo user (view-only)

## Folder layout

text
    netvision/
    |-- app.py              Flask routes: login, dashboard, upload, CSV/PDF export
    |-- model.py            Validation, Isolation Forest, severity, evaluation metrics
    |-- database.py         SQLite: admins, results, alerts
    |-- charts.py           Dashboard charts
    |-- generate_data.py    Creates synthetic labelled data
    |-- requirements.txt    Python dependencies
    |-- data/               Dataset CSV
    |-- templates/          login.html, dashboard.html
    |-- static/             Static files
    `-- docs/               Documentation


## How to run locally

1. Install dependencies:


    pip install -r requirements.txt


2. Generate the dataset:


python generate_data.py


3. Set the environment variables (use your own values):


ADMIN_PASSWORD=your-strong-password
NETVISION_SECRET=a-long-random-string


4. Start the app:


python app.py


5. Open http://127.0.0.1:5000

## Notes

- The dataset is synthetic and the alerts are simulated, not verified security incidents.
- The admin password is not stored in the code. It is read from the ADMIN_PASSWORD environment variable.
