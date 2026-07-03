# 🛡️ OAuthPhish Analyzer

[![Python](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-stable-brightgreen.svg)]()

**OAuthPhish Analyzer** is a command‑line tool that detects OAuth token‑theft attacks targeting Facebook and Instagram. It follows redirect chains, extracts OAuth parameters, evaluates risk levels, and identifies dangerous permissions – all without ever executing a login.

---

## ✨ Features

- **🔗 Full Redirect Tracing** – Follows HTTP redirects (301, 302, 303, 307, 308) and client‑side redirects (meta refresh, JavaScript).
- **🔍 OAuth Parameter Extraction** – Detects `client_id`, `redirect_uri`, `scope`, `response_type` from any URL in the chain.
- **🎯 Facebook/Instagram Intelligence** – Identifies impersonated Facebook endpoints and queries the Graph API to fetch app info.
- **⚠️ Risk Scoring** – Combines multiple indicators (dangerous scopes, suspicious domains, redirect cloaking) to assign a clear risk level: `SAFE` → `LOW` → `MEDIUM` → `HIGH` → `CRITICAL`.
- **📊 Detailed Reporting** – Shows redirect hops, permissions the attacker would receive, app details, and mitigation steps.
- **📁 Batch Analysis** – Analyze multiple URLs from a file and export results to JSON.
- **🧾 Built‑in Revocation Guide** – Provides step‑by‑step instructions to revoke compromised tokens from Facebook & Instagram.

---

## 🚀 Quick Start

### Prerequisites

- Python 3.8+
- `pip` (Python package manager)

### Installation

```bash
# Clone the repository
git clone https://github.com/NULL200OK/oauthphish.git
cd oauthphish
```
## Basic Usage :
```bash
# Analyze a single URL
python oauthphish.py -u "https://bit.ly/suspicious-link"

# Quiet mode (minimal output)
python oauthphish.py -u "https://facebook.com/dialog/oauth?client_id=123&..." --quiet

# Analyze a list of URLs from a file
python oauthphish.py -f urls.txt

# Save results to a JSON file
python oauthphish.py -f urls.txt -o report.json

# Show the token revocation guide
python oauthphish.py --guide
```
---
## 📝 Example Output :
```bash
══════════════════════════════════════════════════════
                    ANALYSIS REPORT
══════════════════════════════════════════════════════

Original URL: https://bit.ly/3xyzABC
Final URL:    https://evil-domain.com/oauth?client_id=123456...
Redirect Hops: 4
OAuth Detected: Yes
Facebook OAuth: Yes

Risk Level:    CRITICAL

Risk Factors:
  ▸ OAuth tokens sent to external domain: evil-domain.com
  ▸ CRITICAL: High-risk permissions requested (scope risk score: 12)
  ▸ Suspicious URL pattern: bit.ly/

Permissions Granted to Attacker:
  ⚠ user_photos → READ ALL YOUR PHOTOS
  ⚠ instagram_manage_messages → READ/SEND Instagram DMs
  ⚠ pages_manage_posts → POST TO YOUR PAGES

Verdict: CRITICAL THREAT — This is an active OAuth Token Theft attack. DO NOT click.
```
---
## 🧠 How It Works :
- ** Follow the Chain – The tool makes HTTP requests with redirects disabled and manually traces every hop, including meta‑refresh and JavaScript‑based redirects.

- ** Extract & Classify – It parses OAuth parameters from all URLs, checks for Facebook domains, and maps requested scopes against a built‑in risk database.

- ** Score & Decide – A risk score is calculated based on: suspicious domain patterns, external redirect URIs, dangerous permission sets, and redirect chain length.

- ** App Lookup – If a client_id is found, the Facebook Graph API is queried to show the app’s name and category.

- ** Report & Guide – The final report highlights all risks and, if needed, prints a step‑by‑step guide to revoke tokens immediately.
---
## 🔧 Dependencies :

- requests – for HTTP calls

- colorama – for colorful terminal output

- warnings (standard library) – suppressed for cleaner output
  
**requirements**
```bash
requests>=2.28.0
colorama>=0.4.6
```
---
## 🤝 Contributing :
Contributions are welcome!

Open an issue for bugs or feature requests.

Submit a pull request with a clear description of your changes.

Follow PEP8 style and include docstrings for new functions.

---
## ⚠️ Disclaimer :

This tool is intended for security research, incident response, and educational purposes only. Use it exclusively on URLs you own or have explicit permission to test. The author is not responsible for any misuse or damage caused by this software.

---
## 📄 License :
Distributed under the MIT License. See LICENSE for more information.

---
## 🙏 Acknowledgments :

- Built by Nabeel /NULL200OK/ – dedicated to fighting OAuth phishing.

- Inspired by the growing threat of token‑theft campaigns on social media platforms.
