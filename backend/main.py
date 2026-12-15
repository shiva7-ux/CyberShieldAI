
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse
import os
import ipaddress
import json
import re

import requests
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from transformers import pipeline
from google import genai
from google.genai import types


# ==========================================
# 1. LOAD PROJECT CONFIGURATION
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=True)

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()

GEMINI_MODEL = os.getenv(
    "GEMINI_MODEL",
    "gemini-3.8-flash"
)

gemini_client = None

if GEMINI_API_KEY:
    try:
        gemini_client = genai.Client(api_key=GEMINI_API_KEY)
        print("Gemini API key loaded successfully!")
    except Exception as error:
        print("Gemini client initialization failed:", str(error))
else:
    print("WARNING: Gemini API key not found in project .env file.")

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"


# ==========================================
# 2. BRAND IMPERSONATION CONFIGURATION
# ==========================================

PROTECTED_BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com"],
    "amazon": ["amazon.com"],
    "microsoft": ["microsoft.com"],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "netflix": ["netflix.com"],
    "ebay": ["ebay.com"],
    "linkedin": ["linkedin.com"],
    "yahoo": ["yahoo.com"],
    "dropbox": ["dropbox.com"],
    "adobe": ["adobe.com"],
    "spotify": ["spotify.com"],
    "steam": ["steampowered.com"],
    "icicibank": ["icicibank.com"],
    "hdfcbank": ["hdfcbank.com"],
    "sbi": ["sbi.co.in"],
    "chase": ["chase.com"],
    "bankofamerica": ["bankofamerica.com"]
}

LEET_TRANSLATION = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t"
})


# ==========================================
# 3. LOAD AI MODELS
# ==========================================

classifier = None


@asynccontextmanager
async def lifespan(app: FastAPI):

    global classifier

    print("Starting Cyber Shield AI backend...")

    print("Loading Cyber Shield AI SMS model...")

    try:
        classifier = pipeline(
            "text-classification",
            model="omarash/sms-spam-distilbert",
            device=-1
        )
        print("SMS AI model loaded successfully!")

    except Exception as error:
        classifier = None
        print("SMS AI model could not be loaded:", str(error))

    if gemini_client:
        print("Gemini AI URL analysis enabled.")
    else:
        print("WARNING: Gemini AI URL analysis is unavailable.")

    print("OpenPhish phishing detection enabled.")
    print("Brand impersonation detection enabled.")

    yield

    print("Cyber Shield AI backend stopped.")


app = FastAPI(
    title="Cyber Shield AI",
    description="Intelligent Mobile Cyber Attack Detection System",
    version="2.0",
    lifespan=lifespan
)


# ==========================================
# 4. FRONTEND COMMUNICATION
# ==========================================


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)



# ==========================================
# 5. REQUEST FORMATS
# ==========================================

class MessageRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


# ==========================================
# 6. URL NORMALIZATION
# ==========================================

def normalize_url(url):

    parsed = urlparse(url.strip())

    return parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
        fragment=""
    ).geturl().rstrip("/")


# ==========================================
# 7. DOMAIN SIMILARITY CHECK
# ==========================================

def normalize_brand_text(text):

    return text.lower().translate(LEET_TRANSLATION)


def levenshtein_distance(first, second):

    if len(first) < len(second):
        first, second = second, first

    previous_row = list(range(len(second) + 1))

    for i, char1 in enumerate(first):

        current_row = [i + 1]

        for j, char2 in enumerate(second):

            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1

            substitutions = previous_row[j] + (
                char1 != char2
            )

            current_row.append(
                min(insertions, deletions, substitutions)
            )

        previous_row = current_row

    return previous_row[-1]


# ==========================================
# 8. BRAND IMPERSONATION DETECTION
# ==========================================

def check_brand_impersonation(hostname):

    hostname = hostname.lower().rstrip(".")
    labels = hostname.split(".")

    # Ignore official brand domains and their subdomains.

    for brand, official_domains in PROTECTED_BRANDS.items():

        for official_domain in official_domains:

            if (
                hostname == official_domain
                or hostname.endswith("." + official_domain)
            ):

                return {
                    "detected": False,
                    "brand": None,
                    "reason": None
                }

    # Examine hostname labels.

    for brand in PROTECTED_BRANDS:

        for label in labels:

            if label in ["www", "mail", "ftp"]:
                continue

            normalized_label = normalize_brand_text(label)

            if normalized_label == brand:

                return {
                    "detected": True,
                    "brand": brand,
                    "reason": (
                        f"Website uses the brand name '{brand}' "
                        "outside its known official domain."
                    )
                }

            if (
                normalized_label.startswith(brand + "-")
                or normalized_label.startswith(brand + "_")
            ):

                return {
                    "detected": True,
                    "brand": brand,
                    "reason": (
                        f"Website contains the brand name '{brand}' "
                        "combined with additional domain text."
                    )
                }

            distance = levenshtein_distance(
                normalized_label,
                brand
            )

            if len(brand) >= 5 and distance <= 1:

                return {
                    "detected": True,
                    "brand": brand,
                    "reason": (
                        f"Website domain closely resembles the "
                        f"'{brand}' brand name. Possible impersonation."
                    )
                }

    return {
        "detected": False,
        "brand": None,
        "reason": None
    }


# ==========================================
# 9. OPENPHISH PHISHING DATABASE
# ==========================================

def check_openphish(url):

    try:

        response = requests.get(
            OPENPHISH_FEED_URL,
            timeout=20
        )

        response.raise_for_status()

        parsed_url = urlparse(url)

        target_hostname = (
            parsed_url.hostname or ""
        ).lower().rstrip(".")

        phishing_domains = set()

        for line in response.text.splitlines():

            feed_url = line.strip()

            if not feed_url:
                continue

            feed_parsed = urlparse(feed_url)

            feed_hostname = (
                feed_parsed.hostname or ""
            ).lower().rstrip(".")

            if feed_hostname:
                phishing_domains.add(feed_hostname)

        listed = target_hostname in phishing_domains

        return {
            "available": True,
            "listed": listed,
            "matched_domain": (
                target_hostname if listed else None
            ),
            "error": None
        }

    except requests.RequestException as error:

        print("OpenPhish connection error:", str(error))

        return {
            "available": False,
            "listed": False,
            "matched_domain": None,
            "error": "OpenPhish feed is unavailable."
        }

    except ValueError:

        return {
            "available": False,
            "listed": False,
            "matched_domain": None,
            "error": "Invalid OpenPhish response."
        }


# ==========================================
# 10. GEMINI AI URL ANALYSIS
# ==========================================

def analyze_url_with_gemini(raw_url, hostname):

    if not gemini_client:

        return {
            "available": False,
            "suspicious": False,
            "confidence": 0,
            "reasons": [],
            "error": "Gemini API is not configured."
        }

    prompt = f"""
You are a cybersecurity URL analysis assistant
for a school educational project called Cyber Shield AI.

Analyze the following URL using ONLY its text,
hostname, domain structure and visible URL characteristics.

URL: {raw_url}
Hostname: {hostname}

Look for:
- Phishing-like domain names
- Brand impersonation
- Suspicious spelling or misleading words
- Suspicious URL paths and parameters
- Unusual domain structures
- Attempts to imitate banking, payment or login websites

IMPORTANT:
- Do not claim that you visited the website.
- Do not claim that you checked its live content.
- Do not assume a website is malicious only because it is unfamiliar.
- Do not assume HTTPS guarantees safety.
- If there is insufficient evidence, return suspicious=false.

Return ONLY valid JSON in this exact format:

{{
  "suspicious": false,
  "confidence": 0,
  "reasons": [
    "Short explanation"
  ]
}}

Confidence must be a number between 0 and 100.
Reasons must be a JSON array of short strings.
"""

    try:

        response = gemini_client.models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=0.1,
                response_mime_type="application/json"
            )
        )

        response_text = (response.text or "").strip()

        # Remove JSON markdown fences if returned.

        response_text = re.sub(
            r"^```(?:json)?\s*|\s*```$",
            "",
            response_text,
            flags=re.IGNORECASE
        ).strip()

        result = json.loads(response_text)

        suspicious = result.get("suspicious", False)

        if not isinstance(suspicious, bool):
            suspicious = False

        confidence = result.get("confidence", 0)

        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            confidence = 0

        confidence = max(0, min(100, confidence))

        reasons = result.get("reasons", [])

        if not isinstance(reasons, list):
            reasons = []

        reasons = [
            str(reason)[:300]
            for reason in reasons[:5]
        ]

        return {
            "available": True,
            "suspicious": suspicious,
            "confidence": confidence,
            "reasons": reasons,
            "error": None
        }

    except Exception as error:

        print("Gemini URL analysis error:", str(error))

        return {
            "available": False,
            "suspicious": False,
            "confidence": 0,
            "reasons": [],
            "error": "Gemini analysis could not be completed."
        }


# ==========================================
# 11. HOME API
# ==========================================

@app.get("/")
def home():

    return {
        "project": "Cyber Shield AI",
        "status": "Backend is running successfully",
        "version": "2.0"
    }


# ==========================================
# 12. HEALTH CHECK
# ==========================================

@app.get("/health")
def health():

    return {
        "status": "online",
        "message": "Cyber Shield AI backend is ready",
        "gemini_configured": gemini_client is not None,
        "sms_model_loaded": classifier is not None
    }


# ==========================================
# 13. PROJECT INFORMATION
# ==========================================

@app.get("/project")
def project_info():

    return {
        "name": "Cyber Shield AI",
        "purpose": "Cyber Attack Detection",
        "features": [
            "AI Message Scam Detection",
            "Gemini AI URL Risk Analysis",
            "OpenPhish Phishing Detection",
            "Brand Impersonation Detection",
            "Lookalike Domain Detection",
            "Basic URL Security Analysis"
        ]
    }


# ==========================================
# 14. AI SMS AND WHATSAPP ANALYSIS
# ==========================================

@app.post("/analyze-message")
def analyze_message(request: MessageRequest):

    if classifier is None:

        return {
            "status": "error",
            "message": "AI model is not ready."
        }

    message = request.message.strip()

    if not message:

        return {
            "status": "error",
            "message": "Please enter a message."
        }

    try:

        result = classifier(message)[0]

        label = result["label"].lower()
        score = float(result["score"])

        if label == "spam":

            classification = "SPAM"
            risk_level = "High"

            recommendation = (
                "Be careful. Do not click links, share OTPs, "
                "or send money. Verify the sender independently."
            )

            reasons = [
                "The AI model classified this message as spam."
            ]

        else:

            classification = "HAM"
            risk_level = "Not flagged"

            recommendation = (
                "The AI model did not classify this message as spam. "
                "Still verify unknown senders and links before "
                "taking action."
            )

            reasons = [
                "The AI model classified this message as a normal message."
            ]

        return {
            "status": "success",
            "classification": classification,
            "risk_level": risk_level,
            "model_score_percent": round(score * 100, 2),
            "reasons": reasons,
            "recommendation": recommendation,
            "notice": (
                "AI results are not guaranteed. "
                "A message classified as normal may still be fraudulent."
            )
        }

    except Exception as error:

        print("SMS analysis error:", str(error))

        return {
            "status": "error",
            "message": "Message analysis could not be completed."
        }


# ==========================================
# 15. URL SECURITY ANALYSIS
# ==========================================

@app.post("/analyze-url")
def analyze_url(request: URLRequest):

    raw_url = request.url.strip()

    # Add HTTPS if the scheme is missing.

    if not raw_url.lower().startswith(
        ("http://", "https://")
    ):

        raw_url = "https://" + raw_url

    # --------------------------------------
    # VALIDATE URL
    # --------------------------------------

    try:

        parsed = urlparse(raw_url)

        hostname = parsed.hostname

        if (
            parsed.scheme not in ["http", "https"]
            or not hostname
            or "." not in hostname
            or any(char.isspace() for char in raw_url)
        ):

            raise ValueError("Invalid URL")

        _ = parsed.port

    except (ValueError, TypeError):

        return {
            "status": "error",
            "message": "Please enter a valid website URL."
        }

    hostname = hostname.lower().rstrip(".")

    raw_url = normalize_url(raw_url)

    reasons = []

    # --------------------------------------
    # BASIC URL SECURITY CHECKS
    # --------------------------------------

    try:

        ipaddress.ip_address(hostname)

        reasons.append(
            "Website uses an IP address instead of a domain name."
        )

    except ValueError:
        pass

    if parsed.username is not None or parsed.password is not None:

        reasons.append(
            "URL contains suspicious user information."
        )

    if "xn--" in hostname:

        reasons.append(
            "Website uses an encoded international domain name."
        )

    if len(hostname) > 253:

        reasons.append(
            "Website hostname is unusually long."
        )

    # --------------------------------------
    # BRAND IMPERSONATION CHECK
    # --------------------------------------

    brand_result = check_brand_impersonation(hostname)

    brand_detected = brand_result["detected"]

    if brand_detected:

        reasons.append(brand_result["reason"])

        print(
            "Possible brand impersonation detected:",
            hostname,
            "Brand:",
            brand_result["brand"]
        )

    # --------------------------------------
    # OPENPHISH CHECK
    # --------------------------------------

    openphish_result = check_openphish(raw_url)

    openphish_listed = openphish_result["listed"]

    if openphish_listed:

        reasons.append(
            "OpenPhish identified this website as a known phishing domain."
        )

    # --------------------------------------
    # GEMINI AI CHECK
    # --------------------------------------

    gemini_result = analyze_url_with_gemini(
        raw_url,
        hostname
    )

    gemini_suspicious = gemini_result["suspicious"]

    if gemini_suspicious:

        if gemini_result["reasons"]:

            reasons.extend(gemini_result["reasons"])

        else:

            reasons.append(
                "Gemini AI identified suspicious characteristics in the URL."
            )

    # --------------------------------------
    # CHECK SERVICE AVAILABILITY
    # --------------------------------------

    openphish_available = openphish_result["available"]

    gemini_available = gemini_result["available"]

    positive_detection = (
        brand_detected
        or openphish_listed
        or gemini_suspicious
        or bool(reasons)
    )

    # A positive detection can still warn the user
    # when another service is unavailable.
    #
    # A no-threat result requires BOTH services
    # to complete successfully.

    if not openphish_available or not gemini_available:

        if not positive_detection:

            print(
                "URL scan could not complete: "
                "a security service is unavailable."
            )

            return {
                "status": "error",
                "message": (
                    "Security verification could not be completed. "
                    "Please try scanning again."
                ),
                "url": raw_url,
                "gemini": {
                    "status": (
                        "checked" if gemini_available else "unavailable"
                    )
                },
                "openphish": {
                    "status": (
                        "checked" if openphish_available else "unavailable"
                    )
                }
            }

    # --------------------------------------
    # FINAL SECURITY CLASSIFICATION
    # --------------------------------------

    if positive_detection:

        classification = "HIGH_RISK"
        risk_level = "High"

        recommendation = (
            "FAKE / UNSAFE: Avoid opening this website. "
            "Do not enter passwords, bank details, OTPs "
            "or other personal information."
        )

    else:

        classification = "NO_KNOWN_THREATS"
        risk_level = "Not flagged"

        recommendation = (
            "No known threats were identified by Gemini AI "
            "and the completed OpenPhish check. "
            "This does not guarantee that the website is harmless."
        )

    # --------------------------------------
    # RETURN RESULTS
    # --------------------------------------

    return {
        "status": "success",
        "url": raw_url,
        "classification": classification,
        "risk_level": risk_level,
        "reasons": reasons,

        "brand_impersonation": {
            "detected": brand_detected,
            "brand": brand_result["brand"],
            "reason": brand_result["reason"]
        },

        "gemini": {
            "status": (
                "checked" if gemini_available else "unavailable"
            ),
            "model": GEMINI_MODEL,
            "suspicious": gemini_suspicious,
            "confidence": gemini_result["confidence"],
            "reasons": gemini_result["reasons"]
        },

        "openphish": {
            "status": (
                "checked" if openphish_available else "unavailable"
            ),
            "listed": openphish_listed,
            "matched_domain": openphish_result["matched_domain"]
        },

        "recommendation": recommendation,

        "notice": (
            "Gemini analyzes URL text and does not visit the website. "
            "OpenPhish checks its published phishing feed. "
            "A website not flagged by these checks is not guaranteed "
            "to be safe. AI analysis can make mistakes."
        )
    }
