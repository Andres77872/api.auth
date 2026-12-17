"""Generate insert-only v1 bodies and built-in content digests from Python."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.Util.email.templates import TEMPLATES, template_digest  # noqa: E402


SCHEMA = ROOT / "schemas/tables/09_email_activation_tables.sql"
START = "-- BEGIN GENERATED EMAIL CONTENT"
END = "-- END GENERATED EMAIL CONTENT"
SEEDED_CODES = ("patreon_link_proof", "email_credit_grant_notification")


def literal(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "''").replace("\n", "\\n") + "'"


def content() -> str:
    lines = [
        START, "-- Run python scripts/generate_email_seeds.py after modifying built-in templates.",
        "-- Reinstallation must never reactivate or replace an operator's version.",
        "UPDATE email_template_catalog SET builtin_digest = CASE template_code",
    ]
    for code, template in sorted(TEMPLATES.items()):
        if code not in SEEDED_CODES:
            lines.append(f"    WHEN '{code}' THEN '{template_digest(template)}'")
    lines.append("    ELSE NULL END WHERE is_builtin;")
    for code in SEEDED_CODES:
        template = TEMPLATES[code]
        lines.extend([
            "",
            "INSERT INTO email_templates (",
            "    id, template_code, version, subject_template, html_template, text_template,",
            "    is_active, created_at",
            ") VALUES (",
            f"    'tmpl-{code.replace('_','-')}-v1',",
            f"    '{code}',",
            "    1,",
            f"    {literal(template.subject_template)},",
            f"    {literal(template.html_template)},",
            f"    {literal(template.text_template)},",
            "    TRUE,",
            "    UTC_TIMESTAMP()",
            ") ON DUPLICATE KEY UPDATE",
            "    id = id;",
        ])
    return "\n".join([*lines, END])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    sql = SCHEMA.read_text(encoding="utf-8")
    prefix, _, rest = sql.partition(START)
    _, marker, suffix = rest.partition(END)
    if not marker:
        raise SystemExit("Missing generated-content markers")
    expected = prefix + content() + suffix
    if args.check:
        if sql != expected:
            raise SystemExit("SQL email content is out of date")
    else:
        SCHEMA.write_text(expected, encoding="utf-8")


if __name__ == "__main__":
    main()
