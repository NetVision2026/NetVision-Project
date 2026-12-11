live Demo: *Live Demo:* https://netvision-cid0.onrender.com (login: admin / admin123)
 # NETVISION – AI-Powered Network Behaviour Analytics and Anomaly Detection System

## Folder layout
netvision/
├── app.py              Flask routes: login, dashboard, upload, CSV/PDF export
├── model.py            Validation, Isolation Forest, severity, evaluation metrics
├── database.py         SQLite: admins, results, alerts (alert history)
├── generate_data.py Creates SYNTHETIC labelled data -> data/network_traffic.csv
├── requirements.txt
├── data/               dataset CSV
├── templates/  login.html, dashboard.html
├── static/     style.css
├── charts.py           Plotly figures (protocol, severity, activity)
└── docs/ARCHITECTURE.md
```

## Run
```
cd netvision
python -m venv venv
venv\Scripts\activate          (Windows)   |   source venv/bin/activate (Mac/Linux)
pip install -r requirements.txt
python generate_data.py
python app.py
```
Open http://127.0.0.1:5000 and sign in with admin / admin123 (change it in the `admins` table for your demo).

## Dataset format
Required: Duration, Packets, Bytes, Connections, Protocol (TCP/UDP/HTTP).
Optional: Source_IP, Destination_IP, Label (1 = attack, 0 = normal — enables Accuracy/Precision/Recall/F1).
Your original 10-row CSV still works (it needs at least 10 valid rows); upload it with "Analyse CSV".

## Severity rule
Isolation Forest anomaly score (0–1, higher = more unusual), only for rows predicted Anomaly:
High ≥ 0.70, Medium ≥ 0.62, Low otherwise.

## Academic honesty notes
- Alerts are ML outputs on offline datasets: marked "Simulated – unverified", not confirmed incidents.
- This is batch analysis, not live packet capture.
- Use synthetic or authorized datasets only (e.g. generated data, CIC-IDS2017, UNSW-NB15 after mapping columns).
