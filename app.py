"""
app.py
------
Flask web application for the Phishing Link Detector.

Pages:
  /            -> single URL scanner (form)
  /batch       -> batch scanning (paste a list, or upload a CSV)
  /dashboard   -> aggregate analytics across all logged scans
  /history     -> searchable log of every past scan
  /report/<id> -> downloadable PDF for a single logged scan
  /go          -> click-time checkpoint (used by the browser extension)

API:
  POST /api/predict -> JSON in/out, single URL
  POST /api/batch    -> JSON in/out, list of URLs
"""

import io
import csv
from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for

import joblib
import pandas as pd

from features import extract_features, FEATURE_NAMES
import database
import report as report_module

app = Flask(__name__)

# Load the trained model once at startup
_bundle = joblib.load("model.joblib")
MODEL = _bundle["model"]
FEATS = _bundle["feature_names"]

database.init_db()

# In-memory store for the most recent batch run (id -> list[dict]).
# Fine for a single-instance demo/prototype deployment.
_BATCH_STORE = {}
_next_batch_id = [1]


def analyze_url(url: str) -> dict:
    features = extract_features(url)
    X = pd.DataFrame([[features[f] for f in FEATS]], columns=FEATS)

    proba = MODEL.predict_proba(X)[0]
    pred = MODEL.predict(X)[0]
    phishing_prob = float(proba[1])

    reasons = []
    if features["has_ip_address"]:
        reasons.append("The link uses a raw IP address instead of a domain name.")
    if not features["uses_https"]:
        reasons.append("The link does not use HTTPS encryption.")
    if features["is_shortened"]:
        reasons.append("The link uses a URL-shortening service, which can hide the real destination.")
    if features["at_symbol_trick"]:
        reasons.append("The link contains an '@' symbol, a known trick to disguise the real destination.")
    if features.get("is_typosquat"):
        reasons.append(f"The domain closely resembles the brand '{features['typosquat_brand']}' (possible typosquatting).")
    if features["brand_in_subdomain_or_path"]:
        reasons.append("The link mentions a well-known brand name but is not that brand's official domain.")
    if features["suspicious_word_count"] >= 2:
        reasons.append("The link contains multiple words commonly used in phishing attempts (e.g. 'verify', 'login', 'secure').")
    if features["num_hyphens"] >= 3:
        reasons.append("The domain name contains an unusually high number of hyphens.")
    if features["num_subdomains"] >= 3:
        reasons.append("The link uses an unusually large number of subdomains.")
    if features["hostname_entropy"] > 3.8:
        reasons.append("The domain name looks randomly generated.")

    if not reasons and pred == 0:
        reasons.append("No common phishing indicators were found in this link.")
    if not reasons and pred == 1:
        reasons.append("The overall pattern of this link's structure matches known phishing characteristics.")

    return {
        "url": url,
        "verdict": "phishing" if pred == 1 else "legitimate",
        "phishing_probability": round(phishing_prob * 100, 1),
        "reasons": reasons,
        "features": features,
    }


# ---------------------------------------------------------------- Scanner
@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", active="scan")


@app.route("/predict", methods=["POST"])
def predict():
    url = request.form.get("url", "").strip()
    if not url:
        return render_template("index.html", active="scan", error="Please enter a URL to analyze.")
    result = analyze_url(url)
    scan_id = database.log_scan(result, source="web")
    result["scan_id"] = scan_id
    return render_template("index.html", active="scan", result=result)


@app.route("/api/predict", methods=["POST"])
def api_predict():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "Missing 'url' field"}), 400
    result = analyze_url(url)
    scan_id = database.log_scan(result, source="api")
    result["scan_id"] = scan_id
    return jsonify(result)


# ---------------------------------------------------------------- Batch
@app.route("/batch", methods=["GET", "POST"])
def batch():
    if request.method == "GET":
        return render_template("batch.html", active="batch")

    urls = []
    csv_file = request.files.get("csv_file")
    if csv_file and csv_file.filename:
        try:
            df = pd.read_csv(csv_file)
            col = next((c for c in df.columns if c.strip().lower() == "url"), df.columns[0])
            urls = [str(u).strip() for u in df[col].dropna().tolist()]
        except Exception as e:
            return render_template("batch.html", active="batch", error=f"Could not read CSV: {e}")
    else:
        raw = request.form.get("urls", "")
        urls = [line.strip() for line in raw.splitlines() if line.strip()]

    if not urls:
        return render_template("batch.html", active="batch", error="Please paste at least one URL or upload a CSV.")

    results = []
    for u in urls[:500]:  # sane cap for a prototype
        r = analyze_url(u)
        database.log_scan(r, source="batch")
        results.append(r)

    batch_id = _next_batch_id[0]
    _next_batch_id[0] += 1
    _BATCH_STORE[batch_id] = results

    return render_template("batch.html", active="batch", results=results, batch_id=batch_id)


@app.route("/api/batch", methods=["POST"])
def api_batch():
    data = request.get_json(silent=True) or {}
    urls = data.get("urls", [])
    if not isinstance(urls, list) or not urls:
        return jsonify({"error": "Expected JSON body: {'urls': ['https://...', ...]}"}), 400
    results = []
    for u in urls[:500]:
        r = analyze_url(str(u).strip())
        database.log_scan(r, source="api-batch")
        results.append(r)
    return jsonify({"count": len(results), "results": results})


@app.route("/batch/download/<int:batch_id>")
def batch_download(batch_id):
    results = _BATCH_STORE.get(batch_id)
    if not results:
        return "Batch not found or server was restarted.", 404
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["url", "verdict", "phishing_probability", "top_reason"])
    for r in results:
        writer.writerow([r["url"], r["verdict"], r["phishing_probability"], r["reasons"][0] if r["reasons"] else ""])
    mem = io.BytesIO(buf.getvalue().encode("utf-8"))
    return send_file(mem, mimetype="text/csv", as_attachment=True, download_name=f"batch_scan_{batch_id}.csv")


# ---------------------------------------------------------------- Redirect / Click Guard
@app.route("/go")
def go():
    """
    Click-time checkpoint. Instead of a link going straight to its
    destination, it's routed here first (e.g. by the browser extension
    intercepting a click in Gmail/WhatsApp Web) so it can be scanned
    before the user actually lands on it.
    """
    target = request.args.get("url", "").strip()
    if not target:
        return "Missing 'url' parameter.", 400
    result = analyze_url(target)
    scan_id = database.log_scan(result, source="click-guard")
    result["scan_id"] = scan_id
    return render_template("redirect.html", result=result, target=target)


# ---------------------------------------------------------------- Dashboard
@app.route("/dashboard")
def dashboard():
    stats = database.get_stats(days=14)
    return render_template("dashboard.html", active="dashboard", stats=stats)


# ---------------------------------------------------------------- History
@app.route("/history")
def history():
    search = request.args.get("q", "").strip() or None
    verdict_filter = request.args.get("verdict", "all")
    scans = database.get_recent_scans(limit=100, verdict_filter=verdict_filter, search=search)
    return render_template(
        "history.html", active="history", scans=scans,
        search=search, verdict_filter=verdict_filter,
    )


# ---------------------------------------------------------------- PDF report
@app.route("/report/<int:scan_id>")
def report(scan_id):
    scan = database.get_scan(scan_id)
    if not scan:
        return "Scan not found.", 404
    import json
    reasons = json.loads(scan["reasons"])
    features = json.loads(scan["features"])
    pdf_bytes = report_module.build_report(scan, reasons, features)
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"scan_report_{scan_id}.pdf",
    )


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
