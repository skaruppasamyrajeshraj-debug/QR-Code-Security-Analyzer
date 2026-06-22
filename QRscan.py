"""
QRscan.py — QRShield AI entry point.

Run this file to start the QRShield AI web application.
Usage:
    python QRscan.py
Then open http://127.0.0.1:5000 in your browser.
"""

import subprocess
import sys
import os

# Ensure we're running from the project root
os.chdir(os.path.dirname(os.path.abspath(__file__)))

# Auto-install dependencies if needed
REQUIRED = [
    "flask", "pandas", "numpy", "scikit-learn",
    "matplotlib", "opencv-python", "pyzbar", "pillow",
]

def check_install():
    import importlib
    missing = []
    mapping = {
        "flask": "flask", "pandas": "pandas", "numpy": "numpy",
        "scikit-learn": "sklearn", "matplotlib": "matplotlib",
        "opencv-python": "cv2", "pyzbar": "pyzbar", "pillow": "PIL",
    }
    for pkg, mod in mapping.items():
        try:
            importlib.import_module(mod)
        except ImportError:
            missing.append(pkg)
    return missing

missing = check_install()
if missing:
    print(f"[QRScan.py] Installing missing packages: {', '.join(missing)}")
    subprocess.check_call([sys.executable, "-m", "pip", "install", *missing])

# Launch Flask app
from app import app
if __name__ == "__main__":
    print("\n" + "="*55)
    print("  QRShield AI — Intelligent QR Code Detection System")
    print("="*55)
    print("  Open your browser at:  http://127.0.0.1:5000")
    print("  Dashboard:             http://127.0.0.1:5000/dashboard")
    print("  Press CTRL+C to stop.")
    print("="*55 + "\n")
    app.run(debug=False, port=5000)
 