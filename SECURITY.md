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
- Compose binds to `127.0.0.1:3000` and disables the settings page by default. Set credentials before explicitly changing the bind address or enabling settings. Existing `.env` values continue to override these defaults.
- Keep `AUTH_COOKIE_SECURE=true` when serving over HTTPS, including TLS termination at a reverse proxy. Compose passes this setting into the container. Use `false` for local HTTP access.
- Changing a local password revokes existing sessions. Changing environment-managed credentials revokes old sessions after the application restarts with the new values. Users must sign in again after this security update.
- An unreadable or corrupt existing configuration stops application startup and preserves the original file. Restore a trusted backup or repair the file; do not delete it to bypass the error, as doing so can remove locally configured authentication.
- Compose persists `/app/data` in a project-scoped named volume. New volumes inherit writable ownership for the container's `node` user. Custom bind mounts require suitable host-directory permissions.
- Before upgrading an old container without a data mount, stop it and copy `/app/data` to a protected backup **before** recreating or removing it. Follow the guarded migration procedure in [README.md](README.md#从未挂载数据卷的旧容器升级); losing the old container can permanently destroy root CA private keys. Never overwrite an existing data volume during migration.
- Back up the full data directory or volume while the service is stopped, and protect the backups. Ordinary Compose recreation retains the named volume; `docker compose down -v` and explicit volume deletion remove its data. Local runs store data in `./data`.
- Treat every `.key`, `.p12`, and `data/config.json` file as sensitive.
