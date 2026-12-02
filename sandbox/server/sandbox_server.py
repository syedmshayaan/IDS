import os
import uuid
import docker
from flask import Flask, request, jsonify
from functools import wraps

app    = Flask(__name__)
client = docker.from_env()

API_KEY = os.environ["SANDBOX_API_KEY"]
IMAGE   = "python:3.11-slim"

PAYLOAD_FLAGS = ["etc/passwd", "etc/shadow", "rm -rf", "wget", "curl",
                 "base64", "eval", "exec", "chmod", "chown", "sudo",
                 "nc ", "netcat", "nmap", "os.system", "subprocess"]
OUTPUT_FLAGS  = ["/bin/bash", "/bin/sh", "root:x:0", "Permission denied"]

def require_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.headers.get("X-API-Key") != API_KEY:
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated

def is_suspicious(output, payload):
    payload_hit = any(flag in payload.lower() for flag in PAYLOAD_FLAGS)
    output_hit  = any(flag in output for flag in OUTPUT_FLAGS)
    return payload_hit or output_hit

@app.route("/analyze", methods=["POST"])
@require_key
def analyze():
    data = request.get_json(silent=True)
    if not data or "payload" not in data:
        return jsonify({"error": "No payload provided"}), 400

    job_id    = str(uuid.uuid4())
    payload   = str(data["payload"])
    container = None

    try:
        container = client.containers.run(
            IMAGE,
            ["python3", "-c", payload],
            detach=True,
            network_disabled=True,
            mem_limit="64m",
            cpu_period=100000,
            cpu_quota=50000,
        )
        try:
            container.wait(timeout=10)
            output = container.logs().decode("utf-8", errors="replace")
        except Exception:
            container.kill()
            output = "execution timed out after 10 seconds"

        verdict = "malicious" if is_suspicious(output, payload) else "benign"
        return jsonify({"job_id": job_id, "verdict": verdict, "output": output[:500]})

    except Exception as e:
        return jsonify({"job_id": job_id, "verdict": "error", "detail": str(e)})

    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except Exception:
                pass

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001)
