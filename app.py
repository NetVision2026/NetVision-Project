"""NETVISION – Flask application. Run: python app.py  ->  http://127.0.0.1:5000"""
import io, os, uuid
from functools import wraps
import pandas as pd
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from werkzeug.security import check_password_hash
from model import detect, evaluate
import database as db
import charts

app = Flask(__name__)
app.secret_key = os.environ.get("NETVISION_SECRET", "change-this-secret")
DATA = "data/network_traffic.csv"
db.init_db()
STATE = {}

def login_required(f):
    @wraps(f)
    def w(*a, **k):
        return f(*a, **k) if session.get("admin") else redirect(url_for("login"))
    return w

def admin_required(f):
    @wraps(f)
    def w(*a, **k):
        if session.get("role") != "admin":
            flash("Admin access required.")
            return redirect(url_for("dashboard"))
        return f(*a, **k)
    return w

def run(df):
    res = detect(df)
    rid = uuid.uuid4().hex[:8]
    db.save_run(rid, res)
    STATE.update(df=res, run_id=rid, metrics=evaluate(res))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        with db.conn() as c:
            u = c.execute("SELECT * FROM admins WHERE username=?", (request.form.get("username", ""),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form.get("password", "")):
            session["admin"] = u["username"]
            session["role"] = u["role"]
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("login"))

@app.route("/upload", methods=["POST"])
@login_required
@admin_required
def upload():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith(".csv"):
        flash("Please upload a .csv file."); return redirect(url_for("dashboard"))
    try:
        run(pd.read_csv(f)); flash("Dataset analysed successfully.")
    except Exception as e:
        flash(f"Dataset error: {e}")
    return redirect(url_for("dashboard"))

@app.route("/")
@login_required
def dashboard():
    if "df" not in STATE:
        try: run(pd.read_csv(DATA))
        except Exception as e:
            flash(f"Could not load default dataset: {e}. Run python generate_data.py first.")
            return render_template("dashboard.html", empty=True)
    df = STATE["df"]
    q, proto, sev = request.args.get("q", ""), request.args.get("protocol", "All"), request.args.get("severity", "All")
    view = df
    if q: view = view[view.Source_IP.str.contains(q, regex=False) | view.Destination_IP.str.contains(q, regex=False)]
    if proto != "All": view = view[view.Protocol == proto]
    if sev != "All": view = view[view.Severity == sev]
    anomalies = df[df.Prediction == "Anomaly"]
    protocols = [{"name": p, "normal": int(((df.Protocol == p) & (df.Prediction == "Normal")).sum()),
                  "anomaly": int(((df.Protocol == p) & (df.Prediction == "Anomaly")).sum()),
                  "avg_bytes": int(df[df.Protocol == p].Bytes.mean() or 0)} for p in ["TCP", "UDP", "HTTP"]]
    ips = (df.groupby("Source_IP").agg(flows=("Bytes", "size"), anomalies=("Prediction", lambda s: (s == "Anomaly").sum()), bytes=("Bytes", "sum"))
             .sort_values(["anomalies", "bytes"], ascending=False).head(10).reset_index())
    with db.conn() as c:
        alerts = c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 100").fetchall()
    stats = dict(total=len(df), normal=int((df.Prediction == "Normal").sum()), anomalies=len(anomalies),
                 high=int((df.Severity == "High").sum()), medium=int((df.Severity == "Medium").sum()), low=int((df.Severity == "Low").sum()),
                 mb=round(df.Bytes.sum() / 1e6, 2))
    plots = charts.build(df, protocols, stats)
    return render_template("dashboard.html", empty=False, stats=stats, protocols=protocols, ips=ips.to_dict("records"),
                           alerts=alerts, rows=view.head(300).to_dict("records"), metrics=STATE["metrics"], plots=plots,
                           q=q, proto=proto, sev=sev, count=len(view))

@app.route("/export/csv")
@login_required
@admin_required
def export_csv():
    buf = io.BytesIO(STATE["df"].to_csv(index=False).encode())
    return send_file(buf, mimetype="text/csv", as_attachment=True, download_name="netvision_results.csv")

@app.route("/export/pdf")
@login_required
@admin_required
def export_pdf():
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    df, m, st = STATE["df"], STATE["metrics"], getSampleStyleSheet()
    a = df[df.Prediction == "Anomaly"].sort_values("Score", ascending=False)
    buf = io.BytesIO(); doc = SimpleDocTemplate(buf, pagesize=A4)
    items = [Paragraph("NETVISION Anomaly Report", st["Title"]),
             Paragraph("Alerts are ML-generated from an offline dataset. They are SIMULATED and not verified security incidents.", st["Italic"]),
             Paragraph(f"Records: {len(df)} | Anomalies: {len(a)}", st["Normal"])]
    if m: items.append(Paragraph(f"Accuracy {m['accuracy']:.2%} | Precision {m['precision']:.2%} | Recall {m['recall']:.2%} | F1 {m['f1']:.2%}", st["Normal"]))
    items += [Spacer(1, 12), Table([["Source", "Destination", "Proto", "Bytes", "Score", "Severity"]] +
              a[["Source_IP", "Destination_IP", "Protocol", "Bytes", "Score", "Severity"]].values.tolist())]
    doc.build(items); buf.seek(0)
    return send_file(buf, mimetype="application/pdf", as_attachment=True, download_name="netvision_report.pdf")

if __name__ == "__main__":
    app.run(debug=True)
