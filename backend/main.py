import os
import re
from typing import Literal

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from google import genai
from google.genai import errors as genai_errors
from google.genai import types
from jwt import PyJWKClient
from pydantic import BaseModel, Field

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
RAW_MODELS = os.getenv(
    "GEMINI_MODELS",
    os.getenv("GEMINI_MODEL", "gemini-3.8-flash,gemini-3.5-flash-lite"),
)
GEMINI_MODELS = [m.strip() for m in RAW_MODELS.split(",") if m.strip()]
GEMINI_TIMEOUT_MS = int(os.getenv("GEMINI_TIMEOUT_MS", "20000"))
ENABLE_HEURISTIC_FALLBACK = (
    os.getenv("ENABLE_HEURISTIC_FALLBACK", "true").strip().lower() == "true"
)
RAW_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000")
ALLOWED_ORIGINS = [
    origin.strip().rstrip("/")
    for origin in RAW_ORIGINS.split(",")
    if origin.strip()
]

app = FastAPI(title="HackOS Threat Analyzer API", version="0.2.4")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

bearer_scheme = HTTPBearer(auto_error=False)
jwks_client = (
    PyJWKClient(f"{SUPABASE_URL}/auth/v1/.well-known/jwks.json", cache_keys=True)
    if SUPABASE_URL
    else None
)


def build_gemini_client() -> genai.Client | None:
    if not GEMINI_API_KEY:
        return None
    retry_cls = getattr(types, "HttpRetryOptions", None)
    if retry_cls is not None:
        http_options = types.HttpOptions(
            timeout=GEMINI_TIMEOUT_MS,
            retry_options=retry_cls(attempts=1),
        )
    else:
        http_options = types.HttpOptions(timeout=GEMINI_TIMEOUT_MS)
    return genai.Client(api_key=GEMINI_API_KEY, http_options=http_options)


gemini_client = build_gemini_client()


class AnalyzeRequest(BaseModel):
    target_input: str = Field(..., min_length=1, max_length=10000)


class ThreatAnalysis(BaseModel):
    risk_score: int = Field(..., ge=0, le=100)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    findings: list[str] = Field(default_factory=list)
    recommended_fix: str


def verify_supabase_jwt(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header.",
        )

    if not jwks_client or not SUPABASE_URL:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="SUPABASE_URL is not configured on the backend.",
        )

    token = credentials.credentials
    try:
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=["ES256", "RS256"],
            audience="authenticated",
            issuer=f"{SUPABASE_URL}/auth/v1",
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired.",
        )
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {exc}",
        )


def run_heuristic_fallback(target_input: str, reason: str) -> ThreatAnalysis:
    rules: list[tuple[str, int, str, str]] = [
        (
            r"(?i)(\bunion\b\s+\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?|--\s*$|;\s*drop\s+table)",
            85,
            "Potential SQL injection pattern detected (boolean tautology, UNION SELECT, or stacked query).",
            "Use parameterized queries / prepared statements and strict server-side input validation.",
        ),
        (
            r"(?i)(<\s*script\b|javascript:|on(error|load|click)\s*=)",
            75,
            "Potential Cross-Site Scripting (XSS) vector detected (script tag or inline event handler).",
            "Contextually escape untrusted output, sanitize HTML, and enforce a strict Content-Security-Policy.",
        ),
        (
            r"(?i)(;\s*(cat|ls|whoami|id|bash|sh|curl|wget|powershell)\b|\|\s*(sh|bash|cmd)\b|\$\([^)]+\))",
            90,
            "Potential OS command injection pattern detected (shell metacharacters or subshell invocation).",
            "Avoid passing user input to shell commands; use safe library APIs with argument arrays.",
        ),
        (
            r"(\.\./|\.\.\\|/etc/passwd|boot\.ini)",
            70,
            "Potential path traversal sequence detected.",
            "Resolve paths against an allowlisted base directory and reject directory traversal segments.",
        ),
        (
            r"(?i)(AIza[0-9A-Za-z\-_]{35}|sk-[A-Za-z0-9]{20,}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)",
            95,
            "Possible hardcoded API key or private key material exposed in input.",
            "Revoke and rotate the exposed credential immediately and move secrets to environment variables.",
        ),
    ]

    findings: list[str] = [f"[Heuristic fallback — Gemini API unavailable: {reason}]"]
    fixes: list[str] = []
    max_score = 10

    for pattern, score, finding, fix in rules:
        if re.search(pattern, target_input):
            findings.append(finding)
            fixes.append(fix)
            if score > max_score:
                max_score = score

    if len(findings) == 1:
        findings.append("No high-confidence signature matched in offline heuristic scan.")
        fixes.append("Re-run once the Gemini API recovers for full contextual analysis.")

    if max_score >= 90:
        severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "CRITICAL"
    elif max_score >= 70:
        severity = "HIGH"
    elif max_score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return ThreatAnalysis(
        risk_score=max_score,
        severity=severity,
        findings=findings,
        recommended_fix=" ".join(fixes),
    )


@app.get("/")
def root():
    return {"service": "hackos-backend", "status": "running"}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/analyze", response_model=ThreatAnalysis)
def analyze_threat(
    body: AnalyzeRequest,
    _claims: dict = Depends(verify_supabase_jwt),
):
    if not gemini_client:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="GEMINI_API_KEY is not configured on the backend.",
        )

    if not GEMINI_MODELS:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="No Gemini models configured.",
        )

    prompt = (
        "You are a senior application security analyst. "
        "Analyze the following input (log entry, query, header, URL, or code snippet) "
        "for security threats, injection vectors, misconfigurations, or suspicious behavior. "
        "Return a strict JSON object with:\n"
        "- risk_score: integer from 0 (benign) to 100 (critical active exploit)\n"
        "- severity: exactly one of LOW, MEDIUM, HIGH, CRITICAL\n"
        "- findings: concise list of concrete technical observations\n"
        "- recommended_fix: actionable remediation steps\n\n"
        f"INPUT TO ANALYZE:\n{body.target_input}"
    )

    last_error: Exception | None = None
    transient_only = True

    for model_name in GEMINI_MODELS:
        print(f"[analyze] trying model={model_name}", flush=True)
        try:
            response = gemini_client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=ThreatAnalysis,
                    temperature=0.2,
                ),
            )
            if not response.text:
                raise ValueError(f"Empty response from {model_name}.")
            print(f"[analyze] success model={model_name}", flush=True)
            return ThreatAnalysis.model_validate_json(response.text)
        except genai_errors.APIError as exc:
            last_error = exc
            print(f"[analyze] api_error model={model_name} code={exc.code}", flush=True)
            if exc.code in (404, 408, 429, 500, 502, 503, 504):
                continue
            transient_only = False
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Threat analysis failed on {model_name}: {exc}",
            )
        except Exception as exc:
            last_error = exc
            print(f"[analyze] error model={model_name} err={exc}", flush=True)
            # Timeout or network error: try next model or fall back
            continue

    if ENABLE_HEURISTIC_FALLBACK and transient_only:
        print("[analyze] using heuristic fallback", flush=True)
        return run_heuristic_fallback(body.target_input, str(last_error))

    raise HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail=f"All configured models failed: {last_error}",
    )
