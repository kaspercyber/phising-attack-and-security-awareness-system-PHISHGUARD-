Here's the README for PhishGuard, ready to paste.

# PhishGuard

A phishing detection and awareness tool built with Python and Flask. It checks links and emails for warning signs, gives an optional AI second opinion, and trains people to spot phishing with a quiz and a simulated campaign.

## What it does

Paste a link or an email and PhishGuard scores it with rule-based checks. It looks for look-alike domains, suspicious redirects, risky file types, urgent or money-related wording, fee requests, and attempts to move you to WhatsApp or Telegram. Each result lands in one of three bands, with the reasons listed:

- Low Risk (score below 20)
- Suspicious (20 to 49)
- Likely Phishing (50 and above)

## Features

- Check up to 10 links at once, sorted by risk
- Email analysis with plain-English explanations
- Optional AI second opinion, which reviews the message without seeing the rule score and can raise a verdict but never lower it
- Phishing awareness quiz
- Simulated phishing campaign for training (demo data only)

## How the AI second opinion works

PhishGuard tries the Claude API first, then a local Ollama model, and falls back to an offline explanation if neither is available. The message is treated as untrusted data, so instructions hidden inside a phishing email cannot control the AI.

## Requirements

- Python 3.10 or newer
- Flask

## Installation

```
git clone https://github.com/YOUR-USERNAME/phishguard.git
cd phishguard
py -m pip install -r requirements.txt
```

## Usage

```
py phishguard_web.py
```

Open http://127.0.0.1:8000 in your browser.

To enable the Claude AI option, set your own key as an environment variable. Never put it in the code:

```
set ANTHROPIC_API_KEY=your-key-here
```

Without a key, PhishGuard still works using the rules and the offline explanation.

## Screenshots

Add screenshots of the home page, a link check, the multi-link table and the email check here.

## Limitations

PhishGuard is an awareness tool, not a replacement for a full email security gateway. Rules can miss new attack styles, so always treat unexpected links with caution.

## Author

Godswill Chukwuemeka Madu, Cybersecurity student, UNIZIK. Built as part of a capstone project, alongside AegisNet.

Change anything that doesn't match your final code, and use `export` instead of `set` for the key on Linux or Mac. Add your screenshots with `![Link check](phishguard_2_link_check.png)` after uploading the images to the repo.
