# Security Policy

This project manages certificates and private keys, so deployment configuration matters.

## Reporting Vulnerabilities

Please do not open a public issue for a suspected vulnerability. Contact the maintainers privately through the security contact configured on the repository, and include:

- Affected version or commit
- Steps to reproduce
- Impact and any known mitigations

## Deployment Notes

- Set `ADMIN_USERNAME` and `ADMIN_PASSWORD` in any shared or network-exposed deployment.
- Use a long random `SESSION_SECRET` in production.
- Keep `AUTH_COOKIE_SECURE=true` when serving over HTTPS.
- Persist `/app/data` in Docker deployments, but never publish its contents.
- Treat every `.key`, `.p12`, and `data/config.json` file as sensitive.
