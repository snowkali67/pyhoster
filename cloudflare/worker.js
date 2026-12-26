// Workers لا يشغّل عمليات بايثون دائمة، فيبقى الخادم على Railway ونمرّر إليه /api
export default {
  fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
    const backend = new URL(env.BACKEND_URL);
    url.protocol = backend.protocol;
    url.host = backend.host;
    return fetch(new Request(url, request), { redirect: "manual" });
  },
};
