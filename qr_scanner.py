"""
qr_scanner.py - QR code decoding utilities using OpenCV QRCodeDetector.
"""

import cv2
import numpy as np
from PIL import Image

# Initialize the OpenCV QR Code Detector
detector = cv2.QRCodeDetector()


def decode_qr(image_path: str) -> dict:
    """
    Decode a QR code from an image file using OpenCV QRCodeDetector.

    Returns a dict:
        {
            "success": bool,
            "url": str | None,
            "raw_data": str | None,
            "error": str | None
        }
    """
    try:
        # Load image with PIL (handles more formats), convert to OpenCV format
        pil_img = Image.open(image_path).convert("RGB")
        cv_img = cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)

        # Decode using OpenCV QRCodeDetector
        data, _, _ = detector.detectAndDecode(cv_img)

        if not data:
            # Retry with grayscale — improves detection on some images
            gray = cv2.cvtColor(cv_img, cv2.COLOR_BGR2GRAY)
            data, _, _ = detector.detectAndDecode(gray)

        if not data:
            return {"success": False, "url": None, "raw_data": None,
                    "error": "No QR code found in the image."}

        return {"success": True, "url": data, "raw_data": data, "error": None}

    except Exception as exc:
        return {"success": False, "url": None, "raw_data": None, "error": str(exc)}
