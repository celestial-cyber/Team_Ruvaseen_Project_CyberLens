import os
import json

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from dotenv import load_dotenv
from google import genai


# =====================================================
# CONFIGURATION
# =====================================================

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

if not GEMINI_API_KEY:
    raise RuntimeError(
        "GEMINI_API_KEY is missing from .env"
    )


client = genai.Client(
    api_key=GEMINI_API_KEY
)


app = FastAPI(
    title="CyberLens AI Investigation API"
)


# =====================================================
# CORS
# =====================================================

app.add_middleware(
    CORSMiddleware,

    allow_origins=["*"],

    allow_credentials=True,

    allow_methods=["*"],

    allow_headers=["*"],
)


# =====================================================
# REQUEST MODEL
# =====================================================

class InvestigationRequest(BaseModel):

    input_type: str

    content: str


# =====================================================
# AI PROMPT
# =====================================================

SYSTEM_PROMPT = """

You are CyberLens, an AI cybersecurity threat investigation engine.

Your task is to investigate suspicious URLs, emails, messages,
and file descriptions.

You must:

1. Determine whether the artifact is suspicious.
2. Calculate a threat score from 0 to 100.
3. Estimate AI confidence from 0 to 100.
4. Identify the threat type.
5. Identify the threat subtype.
6. Determine attacker intent.
7. Explain why the artifact is suspicious.
8. Reconstruct a plausible attack path.
9. Recommend defensive actions.

IMPORTANT:

Do not claim certainty when evidence is insufficient.

Return ONLY valid JSON.

Use exactly this structure:

{
    "score": 0,
    "confidence": 0,
    "risk": "LOW",
    "type": "Unknown",
    "subtype": "Unknown",

    "evidence": [
        {
            "text": "reason",
            "severity": "LOW"
        }
    ],

    "credential": 0,
    "financial": 0,
    "malware": 0,

    "intent": "Unknown",

    "description": "Explanation",

    "attack_path": [
        {
            "icon": "👤",
            "label": "Victim"
        }
    ],

    "recommendations": [
        {
            "title": "Action",
            "description": "What should be done",
            "severity": "HIGH"
        }
    ]
}

Risk rules:

0-39   = LOW
40-69  = MEDIUM
70-100 = HIGH

Be conservative and explain your reasoning using observable
evidence from the submitted artifact.
"""


# =====================================================
# INVESTIGATION ENDPOINT
# =====================================================

@app.post("/investigate")
async def investigate(
    request: InvestigationRequest
):

    prompt = f"""
{SYSTEM_PROMPT}

Artifact type:
{request.input_type}

Artifact:

{request.content}

Perform the investigation now.
"""


    try:

        response = client.models.generate_content(

            model="gemini-3.6-flash",

            contents=prompt,

            config={
                "response_mime_type": "application/json"
            }

        )


        raw = response.text.strip()

        result = json.loads(raw)


        return result


    except json.JSONDecodeError:

        return {
            "score": 50,
            "confidence": 50,
            "risk": "MEDIUM",
            "type": "Analysis Error",
            "subtype": "Invalid AI response",

            "evidence": [
                {
                    "text": "AI returned an unexpected response format.",
                    "severity": "MEDIUM"
                }
            ],

            "credential": 0,
            "financial": 0,
            "malware": 0,

            "intent": "Unknown",

            "description":
                "The investigation engine could not safely parse the AI response.",

            "attack_path": [],

            "recommendations": []
        }


    except Exception as e:

        print("Gemini error:", e)

        return {
            "score": 0,
            "confidence": 0,
            "risk": "UNKNOWN",
            "type": "Investigation Error",
            "subtype": "AI service unavailable",

            "evidence": [
                {
                    "text": "The AI investigation service could not complete the analysis.",
                    "severity": "HIGH"
                }
            ],

            "credential": 0,
            "financial": 0,
            "malware": 0,

            "intent": "Unknown",

            "description":
                "Gemini investigation failed. Check the backend logs.",

            "attack_path": [],

            "recommendations": []
        }


# =====================================================
# HEALTH CHECK
# =====================================================

@app.get("/")
def health():

    return {
        "status": "online",
        "service": "CyberLens AI Investigation Engine"
    }