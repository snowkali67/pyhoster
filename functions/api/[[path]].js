// يمرّر طلبات /api من Cloudflare Pages إلى خادم بايثون، فيبقى الموقع على نطاق واحد
// وتعمل ملفات الجلسة كما هي. غيّر العنوان بمتغير BACKEND_URL في wrangler.toml.
export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const backend = new URL(env.BACKEND_URL);
  url.protocol = backend.protocol;
  url.hostname = backend.hostname;
  url.port = backend.port;
  return fetch(new Request(url, request), { redirect: "manual" });
}
