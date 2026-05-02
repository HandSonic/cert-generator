# Contributing

Thanks for helping improve cert-generator-v2.

## Development

1. Install dependencies:

```bash
npm install
```

2. Copy the example environment file when you need local overrides:

```bash
cp .env.example .env
```

3. Run the app:

```bash
npm run dev
```

4. Before opening a pull request, verify the production build:

```bash
npm run build
```

## Guidelines

- Do not commit generated certificates, private keys, local `.env` files, or `data/config.json`.
- Keep changes focused and include a clear description of user-visible behavior.
- Prefer existing Nuxt UI and server utility patterns over adding new dependencies.
- Update `README.md` when behavior, configuration, or deployment steps change.
