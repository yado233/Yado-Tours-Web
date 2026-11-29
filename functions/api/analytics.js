
function decodeBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function verifySession(request, password) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)yado_session=([^;]+)/);
  if (!match || !password) return false;

  try {
    const [payload, signature] = match[1].split(".");
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      decodeBase64url(signature),
      new TextEncoder().encode(payload)
    );

    if (!valid) return false;

    const session = JSON.parse(
      new TextDecoder().decode(decodeBase64url(payload))
    );

    return session.email === "yadovvs@gmail.com" &&
      session.expires > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

export async function onRequestGet({ request, env }) {
  const headers = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store"
  };

  if (!(await verifySession(request, env.ADMIN_PASSWORD))) {
    return new Response(JSON.stringify({ error: "No autorizado" }), {
      status: 401,
      headers
    });
  }

  if (!env.CLOUDFLARE_API_TOKEN) {
    return new Response(JSON.stringify({
      error: "Falta configurar el token de Cloudflare"
    }), { status: 500, headers });
  }

  const end = new Date();
  const start = new Date(end.getTime() - 29 * 24 * 60 * 60 * 1000);
  const date = d => d.toISOString().slice(0, 10);

  const query = `
    query ($accountTag: string!, $start: Date!, $end: Date!) {
      viewer {
        accounts(filter: { accountTag: $accountTag }) {
          daily: rumPageloadEventsAdaptiveGroups(
            limit: 100
            filter: {
              date_geq: $start
              date_leq: $end
              requestHost: "yado-tours-web.pages.dev"
            }
            orderBy: [date_ASC]
          ) {
            count
            sum { visits }
            dimensions { date }
          }
        }
      }
    }
  `;

  try {
    const response = await fetch(
      "https://api.cloudflare.com/client/v4/graphql",
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${env.CLOUDFLARE_API_TOKEN}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          query,
          variables: {
            accountTag: "61a7127c24cea736ac24c41f61c4eb2e",
            start: date(start),
            end: date(end)
          }
        })
      }
    );

    const result = await response.json();

    if (!response.ok || result.errors?.length) {
      return new Response(JSON.stringify({
        error: "Cloudflare no pudo consultar las estadísticas",
        details: result.errors?.map(e => e.message) || []
      }), { status: 502, headers });
    }

    const daily =
      result.data?.viewer?.accounts?.[0]?.daily || [];

    return new Response(JSON.stringify({
      success: true,
      period: "30 días",
      daily
    }), { headers });

  } catch {
    return new Response(JSON.stringify({
      error: "No se pudo conectar con Cloudflare"
    }), { status: 502, headers });
  }
}
