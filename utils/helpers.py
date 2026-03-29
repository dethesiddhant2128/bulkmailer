import re
import dns.resolver


def validate_email(email):
    """Check if email has a valid format."""
    pattern = r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email.strip()) is not None


def verify_domain_mx(domain):
    """
    Check if the email domain has valid MX records.
    Returns True if the domain can receive email, False otherwise.
    Catches typos like @gmial.com, @yaho.com, fake domains etc.
    Note: Cannot verify individual mailboxes (Gmail blocks this by design).
    """
    try:
        records = dns.resolver.resolve(domain, 'MX', lifetime=5)
        return len(records) > 0
    except (dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            Exception):
        return False


def parse_csv(file):
    """
    Parse a CSV file and extract email addresses.
    Looks for a column named 'email' (case-insensitive),
    or falls back to the first column.
    """
    import pandas as pd

    try:
        df = pd.read_csv(file)
        cols_lower = {c.lower(): c for c in df.columns}
        if 'email' in cols_lower:
            col = cols_lower['email']
        else:
            col = df.columns[0]

        return [str(e).strip() for e in df[col].dropna() if str(e).strip()]
    except Exception as e:
        print(f"[CSV Parse Error] {e}")
        return []