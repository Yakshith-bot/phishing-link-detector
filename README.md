# Phishing Link Detector

A CLPBL project (Cyber Security — 24MC205B) built with **Python, Flask, scikit-learn, pandas, and NumPy**.

It analyzes a URL's structure and wording (no live browsing — no page is ever visited) and classifies it as **legitimate** or **phishing** using a trained Random Forest model, with a plain-English explanation of why.

## Features

| Page | What it does |
|---|---|
| **Scan** (`/`) | Paste one URL, get an instant verdict, confidence gauge, and reasons. Every scan can be downloaded as a PDF report. |
| **Batch Scan** (`/batch`) | Paste a list of URLs or upload a CSV — scans all of them at once and returns a results table + downloadable CSV. |
| **Dashboard** (`/dashboard`) | Aggregate analytics across every scan ever run: total scans, phishing rate, a 14-day trend chart, and the most common phishing indicators detected. |
| **History** (`/history`) | Full searchable/filterable audit log of every scan, with per-scan PDF download. |
| **API** (`/api/predict`, `/api/batch`) | JSON endpoints for programmatic/integration use. |
| **Click Guard** (`/go?url=...`) + browser extension | Intercepts links clicked in **Gmail** and **WhatsApp Web** and routes them through the detector *before* they open. Legitimate links auto-continue after a 3-second check; phishing links are blocked with a warning screen. |

## How the detection works

1. **`features.py`** — extracts ~24 lexical/structural features from a URL:
   - Length, symbol counts, digit ratio
   - Raw IP-address hosts, `@`-symbol tricks, URL shorteners, unusual subdomain/hyphen counts
   - HTTPS usage, domain "randomness" (Shannon entropy)
   - Suspicious keywords (`login`, `verify`, `secure`, ...)
   - **Typosquatting detection** — Levenshtein (edit-distance) comparison against ~20 well-known brand names, so `paypa1.com` or `arnazon.com` get flagged even though they don't literally contain the brand name.
2. **`generate_dataset.py`** — builds an 800-URL labeled training set (400 legitimate real-world domains, 400 phishing-style URLs generated from documented attack patterns, including typosquats).
3. **`train_model.py`** — trains a `RandomForestClassifier` and saves it to `model.joblib`.
4. **`database.py`** — SQLite persistence layer. Every scan (web, batch, or API) is logged with its verdict, probability, reasons, and full feature vector.
5. **`report.py`** — generates a one-page PDF report for any logged scan using `fpdf2`.
6. **`app.py`** — the Flask app tying it all together.

## Running it locally

```bash
python -m venv venv
venv\Scripts\activate          # on Windows
# source venv/bin/activate     # on macOS/Linux

pip install -r requirements.txt
python app.py
```

Open **http://localhost:5000**. A SQLite file `scan_history.db` will be created automatically on first run.

To regenerate the dataset/model from scratch (not required — both are already included):
```bash
python generate_dataset.py
python train_model.py
```

## Try it

| URL | Expected verdict |
|---|---|
| `https://www.google.com` | Legitimate |
| `http://192.168.10.5/secure/login-verify` | Phishing — raw IP address |
| `http://paypa1.com/login` | Phishing — **typosquat** of paypal.com |
| `http://arnazon.com/deals` | Phishing — **typosquat** of amazon.com |
| `http://paypal-secure-login.verify-account.tk/update` | Phishing — brand lookalike + suspicious TLD |
| `http://bit.ly/3xYzT9a` | Flagged — link shortener |

## API examples

Single URL:
```bash
curl -X POST http://localhost:5000/api/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypa1.com/login"}'
```

Batch:
```bash
curl -X POST http://localhost:5000/api/batch \
  -H "Content-Type: application/json" \
  -d '{"urls": ["https://google.com", "http://arnazon.com/deals"]}'
```

## Click Guard: checking links from Gmail / WhatsApp before they open

A small browser extension (`browser_extension/`) catches link clicks on **Gmail** (`mail.google.com`) and **WhatsApp Web** (`web.whatsapp.com`) and reroutes them through `/go?url=...` before the browser navigates.

**How it behaves:**
- **Legitimate link** → shows a brief "This link looks safe" screen with a 3-second countdown, then auto-continues.
- **Phishing link** → blocks navigation entirely and shows the specific red flags detected, with "Go back" as the primary action. A small "I understand the risk — continue anyway" link is available, same pattern browsers use for their own Safe Browsing warnings.

**Setup (Chrome / Edge):**
1. Make sure `python app.py` is running.
2. Go to `chrome://extensions` (or `edge://extensions`).
3. Turn on **Developer mode**.
4. Click **Load unpacked** and select the `browser_extension` folder.
5. Open Gmail or web.whatsapp.com and click any link.

**Limitations:** only works for the web versions of Gmail/WhatsApp (not native mobile apps), and requires the Flask server running locally.

## Opening a link directly from the Scan page

If a scan comes back **legitimate**, an **"Open link →"** button appears next to the PDF report download. Phishing results don't get this button.

## Project structure

```
phishing_detector/
├── app.py                  # Flask application (all routes)
├── features.py             # URL feature extraction + typosquat detection
├── database.py             # SQLite scan history + analytics
├── report.py                # PDF report generation
├── generate_dataset.py     # Synthetic training data generator
├── train_model.py          # Model training script
├── dataset.csv             # Generated training data (800 rows)
├── model.joblib             # Trained Random Forest model
├── requirements.txt
├── .gitignore
├── templates/
│   ├── base.html            # Shared layout + nav
│   ├── index.html           # Scan page
│   ├── batch.html           # Batch scan page
│   ├── dashboard.html       # Analytics dashboard
│   ├── history.html         # Audit log
│   └── redirect.html        # Click Guard interstitial (/go)
├── browser_extension/
│   ├── manifest.json        # Chrome/Edge extension config
│   ├── content.js           # Intercepts clicks on Gmail / WhatsApp Web
│   └── popup.html           # Extension status popup
└── README.md
```

## Notes for the report

- **Business Model Canvas tie-in:** the Dashboard and Batch Scan pages support the "Institutional subscriptions" revenue stream and "Small businesses and organizations" customer segment.
- **Chapter 8.2 (Prototyping):** typosquatting detection via Levenshtein distance is a second detection layer beyond the ML model, showing layered defense. The Click Guard browser extension demonstrates the project moving from "a tool you visit" to "protection that meets the user where the risk actually appears."
- **Chapter 8.3 (Testing):** `python train_model.py` prints a classification report/confusion matrix/feature importances including `is_typosquat`.
- **Honesty note:** the model is trained on a synthetically constructed dataset reflecting documented phishing URL characteristics, not live-collected phishing traffic — a real deployment would need that for a production-grade accuracy figure.
