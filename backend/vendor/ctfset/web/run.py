"""Starts the two web challenges on 127.0.0.1:5050.

Only run this on your own machine. It binds to localhost only - do not change this to
0.0.0.0 or expose it to any network. See docs/README.md for the full rules.
"""
from app import create_app

if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5050, debug=False)
