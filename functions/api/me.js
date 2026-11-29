function decodeBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

export async function onRequestGet({ request, env }) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)yado_session=([^;]+)/);

  if (!match || !env.ADMIN_PASSWORD) {
    return new Response("No autorizado", { status: 401 });
  }

  try {
    const [payload, signature] = match[1].split(".");
    if (!payload || !signature) throw new Error("Sesión inválida");

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(env.ADMIN_PASSWORD),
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

    if (!valid) throw new Error("Firma inválida");

    const session = JSON.parse(
      new TextDecoder().decode(decodeBase64url(payload))
    );

    if (
      session.email !== "yadovvs@gmail.com" ||
      session.expires < Math.floor(Date.now() / 1000)
    ) {
      throw new Error("Sesión vencida");
    }

    return new Response(JSON.stringify({
      authenticated: true,
      email: session.email
    }), {
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store"
      }
    });
  } catch {
    return new Response("No autorizado", {
      status: 401,
      headers: { "Cache-Control": "no-store" }
    });
  }
}
