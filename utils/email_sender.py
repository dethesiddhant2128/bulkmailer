import time
import os
from sendgrid import SendGridAPIClient
from sendgrid.helpers.mail import Mail, ReplyTo, Email
from config import Config


def send_bulk_emails(emails, subject, message, reply_to=None, sender_name=None):
    """
    Send emails in batches via SendGrid.
    - from_email  : your verified SendGrid sender (from .env)
    - reply_to    : the logged-in user's registered email
    - sender_name : display name shown in From field e.g. 'Siddhant via BulkMailer'
    Returns a list of (email, status) tuples.
    DB logging is handled by the caller (app.py).
    """
    api_key    = Config.SENDGRID_API_KEY
    from_email = os.getenv("SENDGRID_FROM_EMAIL")

    if not api_key:
        raise RuntimeError("SENDGRID_API_KEY is not set in your .env file.")
    if not from_email:
        raise RuntimeError("SENDGRID_FROM_EMAIL is not set in your .env file.")

    # Build From: "Siddhant via BulkMailer <noreply@yourdomain.com>"
    from_field = Email(from_email, sender_name) if sender_name else Email(from_email)

    sg = SendGridAPIClient(api_key)
    results = []

    for i in range(0, len(emails), Config.BATCH_SIZE):
        batch = emails[i:i + Config.BATCH_SIZE]

        for email in batch:
            try:
                msg = Mail(
                    from_email=from_field,
                    to_emails=email,
                    subject=subject,
                    html_content=message.replace("{{email}}", email)
                )

                # Set user's registered email as Reply-To
                if reply_to:
                    msg.reply_to = ReplyTo(reply_to)

                response = sg.send(msg)

                if 200 <= response.status_code < 300:
                    results.append((email, "Success"))
                else:
                    results.append((email, "Failed"))

            except Exception as e:
                print(f"[SendGrid Error] {email}: {e}")
                results.append((email, "Failed"))

        if i + Config.BATCH_SIZE < len(emails):
            time.sleep(Config.DELAY)

    return results


def send_otp_email(to_email, otp):
    """Send a 6-digit OTP to the given email address."""
    api_key    = Config.SENDGRID_API_KEY
    from_email = os.getenv("SENDGRID_FROM_EMAIL")

    if not api_key or not from_email:
        raise RuntimeError("SendGrid credentials not configured.")

    sg = SendGridAPIClient(api_key)

    html = f"""
    <div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:2rem;background:#f9fafb;border-radius:16px;">
        <h2 style="color:#6366f1;margin-bottom:8px;">Verify your email</h2>
        <p style="color:#4b5563;font-size:15px;">Use the code below to complete your BulkMailer registration.
        It expires in <strong>10 minutes</strong>.</p>
        <div style="font-size:2.5rem;font-weight:800;letter-spacing:0.3em;color:#1e1b4b;
                    background:#fff;border:2px dashed #6366f1;border-radius:12px;
                    padding:1rem 2rem;text-align:center;margin:1.5rem 0;">
            {otp}
        </div>
        <p style="color:#9ca3af;font-size:13px;">If you didn't request this, ignore this email.</p>
    </div>
    """

    msg = Mail(
        from_email=from_email,
        to_emails=to_email,
        subject="Your BulkMailer verification code",
        html_content=html
    )

    try:
        sg.send(msg)
        return True
    except Exception as e:
        print(f"[OTP Email Error] {e}")
        return False