# CST8919 Lab 2 – Web App Threat Detection

## Overview

A Python Flask application deployed to Azure App Service, with security monitoring and brute-force login detection using Azure Monitor, Log Analytics, and KQL-based alerts.

---

## Part 1: Flask App

The app exposes a `/login` endpoint (POST) that:
- Returns `200` and logs `LOGIN_SUCCESS` for valid credentials
- Returns `401` and logs `LOGIN_FAILED` for invalid credentials
- Returns `400` for missing username/password

All log events are written to stdout with a structured format (`LOGIN_SUCCESS` / `LOGIN_FAILED`) so they are captured by `AppServiceConsoleLogs` in Azure Monitor.

### Deployment Steps

1. Create an Azure App Service (Python 3.11, Linux)
2. Deploy the code (via VS Code Azure extension or `az webapp up`)
3. In **Configuration → General Settings**, set the startup command:
   ```
   gunicorn --bind=0.0.0.0:8000 --timeout 600 app:app
   ```

---

## Part 2: Monitoring Setup

1. Create a **Log Analytics Workspace** in the same region as the App Service.
2. Go to **App Service → Diagnostic settings → Add diagnostic setting**:
   - Enable `AppServiceConsoleLogs`
   - Optionally enable `AppServiceHTTPLogs`
   - Destination: the Log Analytics Workspace
3. Use `test-app.http` with the VS Code REST Client extension to generate test traffic.

---

## Part 3: KQL Query

Run this query in **Log Analytics Workspace → Logs** to detect brute-force login attempts:

```kql
AppServiceConsoleLogs
| where TimeGenerated > ago(1h)
| where ResultDescription contains "LOGIN_FAILED"
| extend
    Username = extract(@"username:\s*(\S+)", 1, ResultDescription),
    IP       = extract(@"ip:\s*(\S+)", 1, ResultDescription)
| summarize
    FailedAttempts = count()
    by bin(TimeGenerated, 5m), Username, IP
| where FailedAttempts > 5
| order by FailedAttempts desc
```

### Query Explanation

| Clause | Purpose |
|---|---|
| `AppServiceConsoleLogs` | Table that receives stdout logs from the App Service |
| `where ResultDescription contains "LOGIN_FAILED"` | Filters to only failed login events |
| `extract(...)` | Parses the `username` and `ip` fields out of the log message string |
| `summarize ... by bin(TimeGenerated, 5m)` | Groups events into 5-minute windows and counts failures per user/IP |
| `where FailedAttempts > 5` | Threshold: more than 5 failures in a window indicates a brute-force attempt |
| `order by FailedAttempts desc` | Shows the most active attackers first |

---

## Part 4: Alert Rule

Configure in **Azure Monitor → Alerts → Create alert rule**:

| Setting | Value |
|---|---|
| Scope | Log Analytics Workspace |
| Condition | Custom log search using the KQL query above |
| Threshold | Greater than `5` |
| Aggregation granularity | 5 minutes |
| Evaluation frequency | 1 minute |
| Severity | 2 (Warning) |
| Action Group | Email notification to your address |

---

## What I Learned

This lab demonstrated how structured logging is the foundation of effective security monitoring. By embedding key fields (`LOGIN_FAILED`, `username`, `ip`) directly into log messages, KQL can parse and aggregate them without any additional instrumentation.

**Challenges faced:**
- Azure diagnostic settings have a 2–5 minute ingestion delay, which makes it hard to validate queries in real time. Patience and understanding the pipeline (app → stdout → AppServiceConsoleLogs) helped.
- The `extract()` regex in KQL requires careful escaping and testing to match the exact log format.

**How I'd improve the detection for production:**
1. **Structured JSON logging** – Emit logs as JSON so KQL can use `parse_json()` instead of `extract()`, making queries more reliable and the schema self-documenting.
2. **Per-IP thresholds** – Add a separate alert for a single IP generating > 3 failures across multiple usernames (credential stuffing pattern).
3. **Geo-anomaly detection** – Flag logins from countries that have never been seen for a given account using `geo_info_from_ip_address()`.
4. **Account lockout** – Beyond just alerting, integrate Logic Apps to automatically block the IP at the WAF level after the threshold is crossed.
5. **Time-of-day baselining** – Use `series_decompose_anomalies()` to detect unusual login volume relative to historical patterns rather than a fixed threshold.

---

## Demo Video
[Youtube Demo](https://youtu.be/T2OP5UFWZfI)

---

## Repository Structure

```
.
├── app.py           # Flask application
├── requirements.txt # Python dependencies
├── startup.txt      # Azure App Service startup command
├── test-app.http    # VS Code REST Client test requests
└── README.md
```
