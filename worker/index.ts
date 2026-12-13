export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    // Only /fileshare/api/* reaches this script (assets.run_worker_first);
    // everything else is served asset-first with SPA fallback.
    return env.FILESHARE.fetch(request);
  },
};
