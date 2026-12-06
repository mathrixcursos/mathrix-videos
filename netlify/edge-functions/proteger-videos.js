// Netlify Edge Function: só entrega /videos/* com token válido (?t=...)
// Variável de ambiente no Netlify: VIDEO_SECRET (mesmo valor guardado no Wix)
const enc = new TextEncoder();
const b64u = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export default async (request, context) => {
  const t = new URL(request.url).searchParams.get("t") || "";
  const [p, sig] = t.split(".");
  if (!p || !sig) return new Response("Faça login no site.", { status: 401 });

  const key = await crypto.subtle.importKey(
    "raw", enc.encode(Netlify.env.get("VIDEO_SECRET") || "x"),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const esperado = b64u(await crypto.subtle.sign("HMAC", key, enc.encode(p)));

  let d = {};
  try { d = JSON.parse(atob(p.replace(/-/g, "+").replace(/_/g, "/"))); } catch (_) {}
  if (esperado !== sig || !d.exp || d.exp < Date.now() / 1000)
    return new Response("Acesso negado.", { status: 403 });

  const resp = await context.next();   // entrega o arquivo (com suporte a avançar/recuar)
  resp.headers.set("Cache-Control", "private, no-store");
  return resp;
};

export const config = { path: "/videos/*" };
