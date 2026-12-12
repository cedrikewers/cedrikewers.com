# cedrikewers.com

Personal site and project showcase. Fully static SPA built with React, TypeScript and Vite, styled with CSS modules. Hosted on Cloudflare Workers (static assets) with GitHub-based deployments via Workers Builds.

## Development

```sh
npm install
npm run dev      # local dev server
npm run build    # type-check + production build into dist/
npm run preview  # preview the production build
```

## Editing content

- Projects: `src/data/projects.ts`
- Profile photo: drop an image into `public/` and set `PROFILE_PHOTO` in `src/pages/Home.tsx`
- Theme colors and fonts: `src/global.css`

## Deployment

Pushes to `main` trigger a Cloudflare Workers Build (`npm run build`, then `npx wrangler deploy`). Configuration lives in `wrangler.jsonc`; the Worker is `cedrikewers-com`, served at https://home.cedrikewers.com and https://www.cedrikewers.com.

The apex `cedrikewers.com` points at a home server (nginx) and is intentionally not managed by this project. The `tres` nav link points to the app hosted there.
