🔗 *Live Demo:* https://netvision-cid0.onrender.com (login: admin / admin123)

# NETVISION - AI-Powered Network Behaviour Analytics and Anomaly Detection System

> Note: free hosting hai, pehli baar khulne mein 50 second lag sakte hain.

## Features
- Isolation Forest se anomaly detection
- Dashboard: protocol analysis, severity chart, network activity
- Analyse CSV, Export CSV aur PDF report
- Model evaluation: Accuracy, Precision, Recall, F1

## Folder layout

netvision/
├── app.py            Flask routes: login, dashboard, upload, CSV/PDF export
├── model.py          Validation, Isolation Forest, severity, evaluation metrics
├── database.py       SQLite: admins, results, alerts (alert history)
├── generate_data.py  Creates SYNTHETIC labelled data -> data/network_traffic.csv
├── requirements.txt
├── data/             dataset CSV
├── templates/        login.html, dashboard.html
├── static/           style.css
├── charts.py         Plotly figures (protocol, severity, activity)
└── docs/ARCHITECTURE.md


## Run

cd netvision
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python generate_data.py
python app.py

Open http://127.0.0.1:5000 and sign in with admin / admin123.

## Dataset format
- Required: Duration, Packets, Bytes, Connections, Protocol (TCP/UDP/HTTP)
- Optional: Source_IP, Destination_IP, Label (1 = attack, 0 = normal), jisse Accuracy/Precision/Recall/F1 nikalte hain
- Kam se kam 10 valid rows chahiye. "Analyse CSV" se upload karo.

## Severity rule
Isolation Forest anomaly score (0-1, higher = more unusual), sirf Anomaly rows ke liye:
High >= 0.70, Medium >= 0.62, Low otherwise.

## Academic honesty notes
- Alerts offline datasets pe ML output hain: "Simulated - unverified", confirmed incidents nahi.
- Ye batch analysis hai, live packet capture nahi.
- Sirf synthetic ya authorized datasets use karo (jaise generated data, CIC-IDS2017, UNSW-NB15).
