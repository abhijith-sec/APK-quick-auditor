# APK Quick Auditor

A small, local static checker for Android APKs, with a web UI and a CLI for CI pipelines.

## Checks
- Debuggable, backup and cleartext traffic settings
- Exported activities, services, receivers and providers
- Hardcoded keys and tokens (pattern matching)
- Sensitive permissions
- Signature scheme and debug certificate

Findings are mapped to the OWASP Mobile Top 10 (2024).

## Run
Requires Python 3.10 or newer.

```bash
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py                 # open http://127.0.0.1:5000
```

CLI:

```bash
python cli.py app.apk --fail-on high
```

## Limitations
This is a first-pass triage tool, not a full assessment. It does not decompile code or test the app at runtime, so expect false positives and misses. Verify each finding.

## Responsible use
Audit only apps you own or have permission to test.

## License
MIT
