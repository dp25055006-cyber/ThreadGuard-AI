import logging
import os
from pydantic import BaseModel, ConfigDict
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from app.threads_api.campaign_api import router as campaign_router
from app.threads_api.oauth import (
    build_threads_authorization_url,
    exchange_code_for_token,
    save_threads_access_token,
    exchange_for_long_lived_token,
    refresh_long_lived_token,
)

from app.threads_api.service import ThreadsService

from app.threads_api.monitor_api import (
    router as monitoring_router,
)

from app.analyzer.thread_analyzer import analyze_thread

from app.database.database import (
    initialize_database,
    get_connection,
)

from app.database.repository import (
    save_analysis,
    get_analysis,
    get_analysis_history,
    get_analysis_statistics,
    get_report_history,
)

from app.threat_intel.indicator_db import (
    KNOWN_BAD_DOMAINS,
    KNOWN_BAD_URLS,
)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger("threadguard.security")
def validate_production_configuration() -> None:
    environment = os.getenv(
        "THREADGUARD_ENV",
        "development",
    ).strip().lower()

    if environment != "production":
        return

    required_variables = [
        "THREADS_APP_ID",
        "THREADS_APP_SECRET",
        "THREADS_ACCESS_TOKEN",
    ]

    missing_variables = [
        variable
        for variable in required_variables
        if not os.getenv(variable, "").strip()
    ]

    if missing_variables:
        raise RuntimeError(
            "Missing required production configuration: "
            + ", ".join(missing_variables)
        )

MAX_REQUEST_BODY_SIZE = 10_000


class RequestSecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        content_length = request.headers.get("content-length")

        if content_length:
            try:
                if int(content_length) > MAX_REQUEST_BODY_SIZE:
                    logger.warning(
                        "Rejected oversized request: %s %s",
                        request.method,
                        request.url.path,
                    )

                    from fastapi.responses import JSONResponse

                    return JSONResponse(
                        status_code=413,
                        content={
                            "detail": "Request body is too large."
                        },
                    )

            except ValueError:
                logger.warning(
                    "Invalid Content-Length header: %s",
                    content_length,
                )

                from fastapi.responses import JSONResponse

                return JSONResponse(
                    status_code=400,
                    content={
                        "detail": "Invalid request."
                    },
                )

        response = await call_next(request)

        return response

# ---------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------

app = FastAPI(
    title="ThreadGuard AI"
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
    allow_credentials=False,
    allow_methods=[
        "GET",
        "POST",
        "PUT",
        "DELETE",
        "OPTIONS",
    ],
    allow_headers=[
        "Content-Type",
        "Authorization",
    ],
)
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = (
            "strict-origin-when-cross-origin"
        )
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )

        return response


app.add_middleware(RequestSecurityMiddleware)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=[
        "127.0.0.1",
        "localhost",
        "testserver",
        "*.trycloudflare.com",
    ]
)

# ---------------------------------------------------------
# Static files
# ---------------------------------------------------------

app.mount(
    "/static",
    StaticFiles(
        directory="app/static"
    ),
    name="static",
)


# ---------------------------------------------------------
# Templates
# ---------------------------------------------------------

templates = Jinja2Templates(
    directory="app/templates"
)


# ---------------------------------------------------------
# Database initialization
# ---------------------------------------------------------

initialize_database()
validate_production_configuration()

# ---------------------------------------------------------
# Monitoring API
# ---------------------------------------------------------

app.include_router(
    monitoring_router
)
app.include_router(campaign_router)

# ---------------------------------------------------------
# Request models
# ---------------------------------------------------------

class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        str_min_length=1,
        str_max_length=5000,
    )

    post_text: str
# ---------------------------------------------------------
# Home
# ---------------------------------------------------------

@app.get(
    "/",
    response_class=HTMLResponse
)
def home(request: Request):

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={}
    )


# ---------------------------------------------------------
# Health
# ---------------------------------------------------------

@app.get("/health")
def health():

    database_status = "OFFLINE"

    try:

        connection = get_connection()

        connection.execute(
            "SELECT 1"
        )

        connection.close()

        database_status = "ONLINE"

    except Exception:

        database_status = "OFFLINE"

    detection_engine = (
        "ONLINE"
        if database_status == "ONLINE"
        else "OFFLINE"
    )

    return {
        "project": "ThreadGuard AI",
        "status": "running",
        "detection_engine": detection_engine,
        "database": database_status,
    }


# ---------------------------------------------------------
# Threads OAuth login
# ---------------------------------------------------------

@app.get("/auth/threads/login")
def threads_login():

    try:

        authorization_url = (
            build_threads_authorization_url()
        )

        return RedirectResponse(
            url=authorization_url
        )

    except ValueError as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )


# ---------------------------------------------------------
# Threads OAuth callback
# ---------------------------------------------------------

# ---------------------------------------------------------
# Threads OAuth callback
# ---------------------------------------------------------

@app.get("/auth/threads/callback")
def threads_callback(
    code: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
):

    if error:

        detail = (
            error_description
            or error
        )

        raise HTTPException(
            status_code=400,
            detail=(
                "Threads authorization failed: "
                f"{detail}"
            ),
        )

    if not code:

        raise HTTPException(
            status_code=400,
            detail=(
                "Threads authorization code "
                "was not provided."
            ),
        )

    try:

        # -------------------------------------------------
        # Step 1: Exchange authorization code
        # for a short-lived Threads token
        # -------------------------------------------------

        token_data = exchange_code_for_token(
            code
        )

        short_lived_token = (
            token_data.get(
                "access_token"
            )
        )

        if not short_lived_token:

            raise RuntimeError(
                "Threads OAuth succeeded but "
                "no access token was returned."
            )

        # -------------------------------------------------
        # Step 2: Exchange short-lived token
        # for a long-lived Threads token
        # -------------------------------------------------

        long_lived_data = (
            exchange_for_long_lived_token(
                short_lived_token
            )
        )

        long_lived_token = (
            long_lived_data.get(
                "access_token"
            )
        )

        if not long_lived_token:

            raise RuntimeError(
                "Threads long-lived token exchange "
                "succeeded but no access token was returned."
            )

        # -------------------------------------------------
        # Step 3: Save LONG-LIVED token to .env
        # -------------------------------------------------

        save_threads_access_token(
            long_lived_token
        )

        logger.info(
            "Threads OAuth completed successfully. "
            "Long-lived access token saved."
        )

        return {
            "status": "authorized",
            "message": (
                "Threads authorization succeeded "
                "and long-lived token was saved."
            ),
            "user_id": (
                token_data.get(
                    "user_id"
                )
            ),
            "token_received": True,
            "token_saved": True,
            "token_type": "long_lived",
            "expires_in": (
                long_lived_data.get(
                    "expires_in"
                )
            ),
        }

    except Exception as exc:

        logger.exception(
            "ThreadGuard internal error"
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Threads OAuth failed: "
                f"{str(exc)}"
            )
        )


# ---------------------------------------------------------
# Threads authenticated user
# ---------------------------------------------------------

@app.get("/threads/me")
def threads_me():

    try:

        service = ThreadsService()

        return service.get_authenticated_user()

    except Exception as exc:

        raise HTTPException(
            status_code=502,
            detail=(
                "Threads API request failed: "
                f"{exc}"
            ),
        )


# ---------------------------------------------------------
# Threads keyword search
# ---------------------------------------------------------

@app.get("/threads/search")
def threads_search(
    q: str,
    search_type: str = "RECENT",
    limit: int = 10,
):

    try:

        service = ThreadsService()

        posts = service.search_posts(
            query=q,
            search_type=search_type,
            limit=limit,
        )

        return {
            "status": "success",
            "query": q,
            "search_type": search_type,
            "count": len(posts),
            "posts": [
                {
                    "id": post.id,
                    "text": post.text,
                    "username": post.username,
                    "permalink": post.permalink,
                    "timestamp": post.timestamp,
                    "media_type": post.media_type,
                    "media_product_type": (
                        post.media_product_type
                    ),
                }
                for post in posts
            ],
        }

    except Exception as exc:

        raise HTTPException(
            status_code=502,
            detail=(
                "Threads search failed: "
                f"{exc}"
            ),
        )


# ---------------------------------------------------------
# Manual text analysis
# ---------------------------------------------------------

@app.post("/api/analyze")
def analyze_post(
    request: AnalyzeRequest
):

    post_text = (
        request.post_text.strip()
    )
    logger.info(
        "Threat analysis request received | text_length=%d",
        len(post_text),
    )

    if not post_text:

        raise HTTPException(
            status_code=400,
            detail=(
                "Post text cannot be empty."
            ),
        )

    try:

        result = analyze_thread(
            post_text
        )

        database_id = save_analysis(
            result
        )

        result["database_id"] = (
            database_id
        )

        return result

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Analysis failed: "
                f"{str(exc)}"
            ),
        )


# ---------------------------------------------------------
# Long-lived Threads token
# ---------------------------------------------------------

@app.get(
    "/threads/token/long-lived"
)
def threads_long_lived_token():

    try:

        access_token = os.getenv(
            "THREADS_ACCESS_TOKEN",
            ""
        ).strip()

        if not access_token:

            raise ValueError(
                "THREADS_ACCESS_TOKEN is not configured."
            )

        token_data = (
            exchange_for_long_lived_token(
                access_token
            )
        )

        new_token = (
            token_data.get(
                "access_token"
            )
        )

        if not new_token:

            raise RuntimeError(
                "Threads long-lived token was not returned."
            )

        save_threads_access_token(
            new_token
        )

        return {
            "status": "success",
            "message": (
                "Long-lived Threads access token "
                "obtained and saved."
            ),
            "token_received": True,
            "expires_in": (
                token_data.get(
                    "expires_in"
                )
            ),
        }

    except Exception as exc:

        raise HTTPException(
            status_code=502,
            detail=str(exc),
        )


# ---------------------------------------------------------
# Refresh Threads token
# ---------------------------------------------------------

@app.get(
    "/threads/token/refresh"
)
def threads_refresh_token():

    try:

        access_token = os.getenv(
            "THREADS_ACCESS_TOKEN",
            ""
        ).strip()

        if not access_token:

            raise ValueError(
                "THREADS_ACCESS_TOKEN is not configured."
            )

        token_data = (
            refresh_long_lived_token(
                access_token
            )
        )

        new_token = (
            token_data.get(
                "access_token"
            )
        )

        if not new_token:

            raise RuntimeError(
                "Threads refreshed token was not returned."
            )

        save_threads_access_token(
            new_token
        )

        return {
            "status": "success",
            "message": (
                "Threads access token refreshed "
                "and saved."
            ),
            "token_received": True,
            "expires_in": (
                token_data.get(
                    "expires_in"
                )
            ),
        }

    except Exception as exc:

        raise HTTPException(
            status_code=502,
            detail=str(exc),
        )


# ---------------------------------------------------------
# Analysis history
# ---------------------------------------------------------

@app.get("/api/history")
def history(
    limit: int = 50
):

    if limit < 1:

        raise HTTPException(
            status_code=400,
            detail=(
                "Limit must be at least 1."
            ),
        )

    if limit > 100:

        raise HTTPException(
            status_code=400,
            detail=(
                "Limit cannot be greater than 100."
            ),
        )

    try:

        analyses = (
            get_analysis_history(
                limit=limit
            )
        )

        return {
            "count": len(analyses),
            "history": analyses,
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Could not load analysis history: "
                f"{str(exc)}"
            ),
        )


# ---------------------------------------------------------
# Reporting
# ---------------------------------------------------------

@app.get("/api/reports")
def reports():
    """
    Return the complete analysis dataset for the Reports page.

    This endpoint is intentionally separate from /api/history,
    whose 100-record limit is retained for the normal history UI.
    """

    try:
        reports_data = get_report_history()

        return {
            "count": len(reports_data),
            "reports": reports_data,
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Could not load report data: "
                f"{str(exc)}"
            ),
        )


# ---------------------------------------------------------
# Analysis statistics
# ---------------------------------------------------------

@app.get("/api/statistics")
def statistics():

    try:

        stats = (
            get_analysis_statistics()
        )

        return stats

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Could not load statistics: "
                f"{str(exc)}"
            ),
        )


# ---------------------------------------------------------
# Analysis detail
# ---------------------------------------------------------

@app.get(
    "/api/history/{analysis_id}"
)
def analysis_detail(
    analysis_id: int
):

    if analysis_id < 1:

        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid analysis ID."
            ),
        )

    try:

        analysis = get_analysis(
            analysis_id
        )

        if analysis is None:

            raise HTTPException(
                status_code=404,
                detail=(
                    "Analysis not found."
                ),
            )

        return analysis

    except HTTPException:

        raise

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Could not load analysis: "
                f"{str(exc)}"
            ),
        )


# ---------------------------------------------------------
# Threat intelligence
# ---------------------------------------------------------

@app.get(
    "/api/threat-intelligence"
)
def threat_intelligence():

    try:

        return {
            "status": "ONLINE",
            "source": (
                "Local development intelligence database"
            ),

            "known_bad_domains": sorted(
                list(KNOWN_BAD_DOMAINS)
            ),

            "known_bad_urls": sorted(
                list(KNOWN_BAD_URLS)
            ),

            "domain_count": len(
                KNOWN_BAD_DOMAINS
            ),

            "url_count": len(
                KNOWN_BAD_URLS
            ),

            "note": (
                "This is a synthetic local threat-intelligence "
                "database for development and testing. "
                "Unknown indicators are not automatically considered safe."
            ),
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=(
                "Could not load threat intelligence: "
                f"{str(exc)}"
            ),
        )