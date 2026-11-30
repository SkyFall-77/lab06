"""Минимальное приложение для отсутствовавшего в материалах app/app.py."""
import os
from flask import Flask, jsonify

app = Flask(__name__)
# В защищённой конфигурации ключ не нужен: приложение не использует сессии.
app.secret_key = os.environ.get("APP_SECRET_KEY")


@app.get("/")
def index():
    return "Lab06: Docker CIS Benchmark and Trivy\n"


@app.get("/health")
def health():
    return jsonify(status="ok")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000,
            debug=os.environ.get("DEBUG", "false").lower() == "true")
