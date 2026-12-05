"""Sending emails. Every feature calls send_email(to, subject, body) and nothing else.

EMAIL_BACKEND in .env decides what really happens:
- console: print the email in the server terminal (on your laptop, copy the link from there)
- smtp:    really send it through an email provider (SMTP_HOST, SMTP_USER, SMTP_PASSWORD)
- memory:  keep it in `outbox` (tests use this to check what was sent)

Endpoints send emails with FastAPI's BackgroundTasks, after the response is returned,
so the user never waits for the email provider.
"""

import logging
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage

from app.core.config import get_settings

logger = logging.getLogger(__name__)


@dataclass
class Email:
    to: str
    subject: str
    body: str


outbox: list[Email] = []  # only filled by the "memory" backend


def send_email(to: str, subject: str, body: str) -> None:
    settings = get_settings()
    email = Email(to=to, subject=subject, body=body)
    try:
        if settings.email_backend == "memory":
            outbox.append(email)
        elif settings.email_backend == "smtp":
            _send_smtp(email)
        else:
            print(f"\n--- EMAIL to {to} ---\nSubject: {subject}\n\n{body}\n--- END EMAIL ---\n")
    except Exception:
        # The response was already sent, so we can only log it. A retry queue can come later.
        logger.exception("Could not send email to %s", to)


def _send_smtp(email: Email) -> None:
    settings = get_settings()
    message = EmailMessage()
    message["From"] = settings.email_from
    message["To"] = email.to
    message["Subject"] = email.subject
    message.set_content(email.body)
    with smtplib.SMTP(settings.smtp_host or "", settings.smtp_port, timeout=10) as smtp:
        smtp.starttls()
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password or "")
        smtp.send_message(message)
