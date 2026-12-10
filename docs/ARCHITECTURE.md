# NETVISION Architecture

```
 [Admin Browser] --login--> [Flask app.py] --session--> dashboard
        |                          |
   upload CSV                      v
        |                 model.validate() -> clean DataFrame (Pandas)
        v                          |
  data/*.csv  --------->  IsolationForest (scikit-learn)
                                   |  score, prediction
                                   v
                          severity() -> Low / Medium / High
                                   |
              +--------------------+---------------------+
              v                    v                     v
       SQLite netvision.db   evaluate() metrics     dashboard.html + Plotly
       (results, alerts,     (needs Label col)      cards, protocol, IP, alerts,
        admins)                                     filters, scatter graph
              |
              v
       /export/csv  /export/pdf (ReportLab)
```

## Data flow
1. Admin signs in (password hashed with Werkzeug, stored in SQLite).
2. Dataset is loaded (default or uploaded) and validated: columns present, numeric, non-negative, ≥10 rows.
3. Features Duration, Packets, Bytes, Connections are log-scaled and fed to Isolation Forest (100 trees, contamination 0.08).
4. Each row gets a score, Normal/Anomaly label and severity; anomalies become alerts in SQLite.
5. Dashboard aggregates by protocol and source IP; search/filter by IP, protocol, severity.
6. With labelled data, accuracy, precision, recall, F1 and confusion matrix are shown.

## Database schema
- admins(id, username, password_hash)
- results(id, run_id, source_ip, destination_ip, protocol, duration, packets, bytes, connections, score, prediction, severity)
- alerts(id, run_id, created_at, source_ip, destination_ip, protocol, severity, score, status)
