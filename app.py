from flask import Flask, request, jsonify, render_template
import requests

app = Flask(__name__)

API_URL = "http://43.134.12.202:20128/v1/chat/completions"
API_KEY = "sk-WaGKTcDXJcvYhJDAdekwqzxlz7etoWCCiigwcp7tbA"
MODEL = "xmtp/mimo-v2.5-pro"

SYSTEM_PROMPT = """You are an expert code security auditor. Analyze the provided code for vulnerabilities.
For each finding, output a JSON array of objects with these fields:
- severity: "CRITICAL", "HIGH", "MEDIUM", "LOW", or "INFO"
- vulnerability: short name (e.g., "SQL Injection", "XSS", "Reentrancy")
- line: line number or range where the issue occurs
- description: detailed explanation of the vulnerability
- fix: suggested fix or mitigation
- cwe: CWE ID if applicable

Analyze for: SQL injection, XSS, command injection, path traversal, insecure deserialization, reentrancy (Solidity), integer overflow, authentication bypass, hardcoded secrets, SSRF, insecure crypto, and any other relevant vulnerabilities.

Return ONLY valid JSON, no markdown fences. If no vulnerabilities found, return an empty array []."""

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    data = request.json
    code = data.get("code", "")
    lang = data.get("language", "auto-detect")
    if not code.strip():
        return jsonify({"error": "No code provided"}), 400
    prompt = f"Language: {lang}\n\n```{code}```"
    try:
        resp = requests.post(
            API_URL,
            headers={"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"},
            json={"model": MODEL, "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt}], "stream": False},
            timeout=120,
        )
        resp.raise_for_status()
        result = resp.json()["choices"][0]["message"]["content"]
        return jsonify({"result": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5010)
