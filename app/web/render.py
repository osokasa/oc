"""Turns a Jinja2 template into an HTML page, with the values every page needs."""
from pathlib import Path

from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from app.security.sessions import csrf_token, current_user
from app.web import view_helpers

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
templates.env.globals.update(label=view_helpers.label, tone=view_helpers.tone, short_time=view_helpers.short_time)


def page(request, name, context, status_code=200):
    """Render a template. Jinja2 escapes every value, so data can never become HTML or script."""
    user = current_user(request)
    context.update({"user": user, "csrf": csrf_token(request), "can_write": bool(user) and user["role"] != "viewer"})
    return templates.TemplateResponse(request, name, context, status_code=status_code)


def go(url):
    """Redirect after a form POST (303 = the browser loads the next page with GET)."""
    return RedirectResponse(url, status_code=303)
