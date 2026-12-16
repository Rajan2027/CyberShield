"""Run VulnLab locally. Binds to 127.0.0.1 only - do not change this to 0.0.0.0."""
from app import create_app

app = create_app()

if __name__ == "__main__":
    print("VulnLab running at http://127.0.0.1:5000  (local only - do not expose this)")
    app.run(host="127.0.0.1", port=5000, debug=False)
