
import sqlite3
import datetime
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from flask import Flask, request, render_template_string, Response, jsonify
from flask_socketio import SocketIO, emit
from apscheduler.schedulers.background import BackgroundScheduler
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import io


app = Flask(__name__)
app.config["SECRET_KEY"] = "secret!"
socketio = SocketIO(app, async_mode="threading")


def init_db():
    conn = sqlite3.connect("scans.db")
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            timestamp TEXT,
            vulnerability TEXT,
            severity TEXT,
            evidence TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_finding(url, vuln_name, severity, evidence, timestamp):
    conn = sqlite3.connect("scans.db")
    c = conn.cursor()
    c.execute("""
        INSERT INTO scans (url, timestamp, vulnerability, severity, evidence)
        VALUES (?, ?, ?, ?, ?)
    """, (url, timestamp, vuln_name, severity, evidence))
    conn.commit()
    conn.close()

init_db()

template = """
<!DOCTYPE html>
<html>
<head>
    <title>Web Vulnerability Scanner</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdn.socket.io/4.5.4/socket.io.min.js"></script>
    <style>
        body { background-color: #f4f6f9; font-family: Arial, sans-serif; }
        .container { margin-top: 30px; }
        .card { box-shadow: 0 4px 8px rgba(0,0,0,0.1); border-radius: 12px; }
        .btn-scan { background-color: #007bff; color: white; }
        .btn-scan:hover { background-color: #0056b3; }
        .severity-high { background: #dc3545; color: white; }
        .severity-medium { background: #ffc107; }
        .severity-low { background: #198754; color: white; }
    </style>
</head>
<body>
<div class="container">
    <div class="card p-4">
        <h1 class="text-center">🔍 Web Vulnerability Scanner</h1>
        <form method="POST" class="text-center mt-3">
            <input type="text" name="url" class="form-control mb-3" placeholder="Enter website URL" required>
            <button type="submit" class="btn btn-scan">Start Scan</button>
            <a href="/dashboard" class="btn btn-secondary">📊 Dashboard</a>
        </form>
        <div id="scan-progress" class="mt-3 text-center text-primary fw-bold"></div>
        <hr>
        {% if results %}
            <h3 class="mt-4">🛡️ Scan Results:</h3>
            <table class="table table-bordered">
                <thead>
                    <tr>
                        <th>Vulnerability</th>
                        <th>Severity</th>
                        <th>Evidence</th>
                    </tr>
                </thead>
                <tbody>
                    {% for r in results %}
                        <tr>
                            <td>{{ r['name'] }}</td>
                            <td class="{% if r['severity']=='High' %}severity-high{% elif r['severity']=='Medium' %}severity-medium{% else %}severity-low{% endif %}">
                                {{ r['severity'] }}
                            </td>
                            <td><pre>{{ r['evidence'] }}</pre></td>
                        </tr>
                    {% endfor %}
                </tbody>
            </table>
            <div class="mt-4">
                <a href="/download/txt" class="btn btn-success">📄 Download TXT Report</a>
                <a href="/download/pdf" class="btn btn-danger">📑 Download PDF Report</a>
                <a href="/" class="btn btn-dark">⬅ Back</a>
            </div>
        {% endif %}
    </div>
</div>
<script>
    var socket = io();
    socket.on("progress", function(data) {
        document.getElementById("scan-progress").innerText = data.message;
    });
</script>
</body>
</html>
"""


def scan_url(url):
    findings = []
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    xss_payload = "<script>alert('XSS')</script>"
    sqli_payload = "' OR '1'='1"

    def progress(msg):
        socketio.emit("progress", {"message": msg})

    def get_forms(url):
        try:
            response = requests.get(url, timeout=5)
            soup = BeautifulSoup(response.content, "html.parser")
            return soup.find_all("form")
        except Exception:
            return []

    def get_form_details(form):
        details = {}
        action = form.attrs.get("action")
        method = form.attrs.get("method", "get").lower()
        inputs = []
        for input_tag in form.find_all("input"):
            input_name = input_tag.attrs.get("name")
            inputs.append({"name": input_name})
        details["action"] = action
        details["method"] = method
        details["inputs"] = inputs
        return details

    def submit_form(form_details, url, payload):
        try:
            target_url = urljoin(url, form_details["action"])
            data = {}
            for input in form_details["inputs"]:
                if input["name"]:
                    data[input["name"]] = payload
            if form_details["method"] == "post":
                return requests.post(target_url, data=data, timeout=5)
            else:
                return requests.get(target_url, params=data, timeout=5)
        except Exception:
            return None

    forms = get_forms(url)
    if not forms:
        findings.append({"name": "No Forms Found", "severity": "Low", "evidence": "No input forms detected."})
    else:
        for i, form in enumerate(forms, start=1):
            details = get_form_details(form)

            progress(f"Testing form #{i} for XSS...")
            response = submit_form(details, url, xss_payload)
            if response and xss_payload in response.text:
                findings.append({
                    "name": f"Form #{i} - XSS",
                    "severity": "High",
                    "evidence": f"Payload: {xss_payload}\nSnippet: {response.text[:150]}..."
                })

            progress(f"Testing form #{i} for SQLi...")
            response = submit_form(details, url, sqli_payload)
            if response and any(err in response.text.lower() for err in ["sql", "mysql", "syntax", "error"]):
                findings.append({
                    "name": f"Form #{i} - SQL Injection",
                    "severity": "High",
                    "evidence": f"Payload: {sqli_payload}\nSnippet: {response.text[:150]}..."
                })

    try:
        resp = requests.get(url, timeout=5)
        if resp.status_code == 200 and "csrf" not in resp.text.lower():
            findings.append({"name": "Possible Missing CSRF Token", "severity": "Medium", "evidence": "No CSRF token detected in forms."})
    except Exception:
        pass

    parsed = urlparse(url)
    if "redirect" in url.lower() or "next" in url.lower():
        findings.append({"name": "Possible Open Redirect", "severity": "Medium", "evidence": f"URL contains open redirect param: {url}"})

    try:
        headers = requests.get(url, timeout=5).headers
        if "X-Frame-Options" not in headers:
            findings.append({"name": "Missing X-Frame-Options", "severity": "Medium", "evidence": "Clickjacking protection not found."})
        if "Content-Security-Policy" not in headers:
            findings.append({"name": "Missing Content-Security-Policy", "severity": "Medium", "evidence": "CSP header not set."})
    except Exception:
        pass

    findings.append({"name": "Scan Info", "severity": "Low", "evidence": f"Scanned URL: {url}\nTime: {timestamp}"})

    for f in findings:
        save_finding(url, f["name"], f["severity"], f["evidence"], timestamp)

    return findings


last_results = []

@app.route("/", methods=["GET", "POST"])
def home():
    global last_results
    results = None
    if request.method == "POST":
        url = request.form["url"]
        results = scan_url(url)
        last_results = results
    return render_template_string(template, results=results)

@app.route("/download/txt")
def download_txt():
    content = ""
    for r in last_results:
        content += f"{r['name']} | Severity: {r['severity']}\nEvidence: {r['evidence']}\n\n"
    return Response(content, mimetype="text/plain", headers={"Content-Disposition": "attachment;filename=scan_report.txt"})

@app.route("/download/pdf")
def download_pdf():
    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pagesize=letter)
    c.setFont("Helvetica", 10)
    y = 750
    for r in last_results:
        text = f"{r['name']} | Severity: {r['severity']}"
        c.drawString(50, y, text)
        y -= 15
        for line in r['evidence'].splitlines():
            c.drawString(70, y, line)
            y -= 15
        y -= 10
        if y < 50:
            c.showPage()
            c.setFont("Helvetica", 10)
            y = 750
    c.save()
    buffer.seek(0)
    return Response(buffer, mimetype="application/pdf", headers={"Content-Disposition": "attachment;filename=scan_report.pdf"})

@app.route("/dashboard")
def dashboard():
    conn = sqlite3.connect("scans.db")
    c = conn.cursor()
    c.execute("SELECT * FROM scans ORDER BY timestamp DESC")
    rows = c.fetchall()
    conn.close()

    severity_counts = {"High": 0, "Medium": 0, "Low": 0}
    for row in rows:
        if row[4] in severity_counts:
            severity_counts[row[4]] += 1

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
<title>Scan Dashboard</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
</head>
<body>
<div class="container mt-5">
    <h1 class="mb-4">📊 Scan Dashboard</h1>
    <a href="/" class="btn btn-dark mb-3">⬅ Back</a>
    <canvas id="severityChart" width="400" height="150"></canvas>
    <table class="table table-bordered mt-4">
        <thead>
            <tr>
                <th>ID</th>
                <th>URL</th>
                <th>Timestamp</th>
                <th>Vulnerability</th>
                <th>Severity</th>
                <th>Evidence</th>
            </tr>
        </thead>
        <tbody>
            {% for row in rows %}
            <tr>
                <td>{{ row[0] }}</td>
                <td>{{ row[1] }}</td>
                <td>{{ row[2] }}</td>
                <td>{{ row[3] }}</td>
                <td>{{ row[4] }}</td>
                <td><pre>{{ row[5] }}</pre></td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
</div>
<script>
var ctx = document.getElementById('severityChart').getContext('2d');
var chart = new Chart(ctx, {
    type: 'bar',
    data: {
        labels: ['High', 'Medium', 'Low'],
        datasets: [{
            label: 'Vulnerabilities Count',
            data: [{{ severity_counts['High'] }}, {{ severity_counts['Medium'] }}, {{ severity_counts['Low'] }}],
            backgroundColor: ['#dc3545','#ffc107','#198754']
        }]
    },
    options: { responsive: true }
});
</script>
</body>
</html>
""", rows=rows, severity_counts=severity_counts)


def scheduled_scan():
    test_url = "http://example.com"
    scan_url(test_url)

scheduler = BackgroundScheduler()
scheduler.add_job(scheduled_scan, "interval", minutes=60)
scheduler.start()


if __name__ == "__main__":
    print(" Starting Web Vulnerability Scanner...")
    print(" Open this link in your browser: http://127.0.0.1:5000")
    socketio.run(app, host="127.0.0.1", port=5000, debug=True)





