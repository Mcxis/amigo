# Amigo redesign — handoff notes

This build keeps the existing Express API and customer/admin functionality while introducing a shared fintech design system, a new public landing page, a dedicated authentication page, improved customer dashboard, and upgraded admin styling.

## Important security changes

- `.env` and `.git` are intentionally excluded from this deliverable.
- Development fallback admin credentials were removed.
- Admin credentials must be provided through environment variables.
- Removed admin credential debug logging.
- Paystack webhook verification now preserves the raw request body before JSON parsing.

## Before production

1. Move the application database from SQLite to persistent PostgreSQL.
2. Add a formal migration system.
3. Add application status/audit history and rejection reasons.
4. Make the server the sole authority for loan calculations, fees and repayment schedules.
5. Complete Paystack webhook/idempotency testing.
6. Add robust authorization, session strategy, backups and monitoring.
7. Complete Terms, Privacy, Loan Terms and applicable Nigerian regulatory review.
8. Run end-to-end tests against a staging environment before switching to production.

The existing SQLite database was not copied into this handoff ZIP so local customer data is not accidentally bundled with the redesigned source.
