"""Builds the "source run" records the dashboard shows on the Overview page.

One record says how one provider did in this scan: OK, NO_DATA,
NOT_CONFIGURED, FAILED, TIMEOUT or RATE_LIMITED.
"""


def make_run(source, kind, status, detail=None):
    """One source run record."""
    return {"source": source, "kind": kind, "status": status, "detail": detail}


def run_from_results(source, kind, result_count, errors):
    """Summarize many calls to one provider (for example one call per IP address)."""
    if errors and result_count == 0:
        first = errors[0]
        return make_run(source, kind, first.status, first.message)
    if errors:
        return make_run(source, kind, "OK", f"{result_count} answers; {len(errors)} lookups failed.")
    if result_count == 0:
        return make_run(source, kind, "NO_DATA", "The provider had nothing for this request.")
    return make_run(source, kind, "OK", f"{result_count} answers.")


def not_configured(source, kind, key_name):
    """Run record for a source whose key is missing in .env."""
    return make_run(source, kind, "NOT_CONFIGURED", f"Add {key_name} to .env to use this source.")
