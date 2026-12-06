"""Security headers added to every response."""

# The server pages use no JavaScript at all and only our own CSS file.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)

# The React dashboard under /app (frontend/dist): scripts only from our own server, never inline.
# Inline styles are allowed because React sets style="" attributes (charts, meters); they cannot run code.
APP_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self' data:; connect-src 'self'; object-src 'none'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)


async def add_security_headers(request, call_next):
    response = await call_next(request)
    is_app = request.url.path == "/app" or request.url.path.startswith("/app/")
    response.headers["Content-Security-Policy"] = APP_CONTENT_SECURITY_POLICY if is_app else CONTENT_SECURITY_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not request.url.path.startswith("/static/"):
        # Scan results are sensitive: the browser must not keep copies.
        response.headers["Cache-Control"] = "no-store"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response
