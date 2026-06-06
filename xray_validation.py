# xray_validation.py


def is_success_http_code(http_code):
    """Return True when curl returns the expected generate_204 status code."""
    return str(http_code).strip() == "204"
