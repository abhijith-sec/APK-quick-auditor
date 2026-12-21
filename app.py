import os
import tempfile

from flask import Flask, jsonify, render_template, request

from auditor import audit

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
app.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1"]


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/audit")
def run_audit():
    upload = request.files.get("apk")
    if not upload or not upload.filename.lower().endswith(".apk"):
        return jsonify(error="Choose a .apk file."), 400
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "upload.apk")
        upload.save(path)
        try:
            return jsonify(audit(path))
        except Exception as exc:
            app.logger.warning("Audit failed: %s", exc)
            return jsonify(error="Could not read this APK. It may be damaged or too large."), 400


@app.errorhandler(413)
def too_large(_):
    return jsonify(error="The file is over 100 MB."), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
