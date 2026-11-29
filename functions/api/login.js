
function base64url(bytes) {
  const array = bytes instanceof Uint8Array
    ? bytes
    : new Uint8Array(bytes);

  let binary = "";
  for (const byte of array) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function jsonResponse(data, status, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

export async function onRequestPost({ request, env }) {
  try {
    const origin = request.headers.get("Origin");
    const siteOrigin = new URL(request.url).origin;

    if (origin !== siteOrigin) {
      return jsonResponse({ error: "No autorizado" }, 403);
    }

    if (!env.ADMIN_PASSWORD) {
      return jsonResponse({
        error: "Falta configurar la contraseña del administrador."
      }, 500);
    }

    let data;

    try {
      data = await request.json();
    } catch {
      return jsonResponse({ error: "Datos inválidos." }, 400);
    }

    const email = String(data.email || "").trim().toLowerCase();
    const password = String(data.password || "");

    if (email !== "yadovvs@gmail.com") {
      return jsonResponse({
        error: "Correo o contraseña incorrectos."
      }, 401);
    }

    const encoder = new TextEncoder();

    const submittedHash = await crypto.subtle.digest(
      { name: "SHA-256" },
      encoder.encode(password)
    );

    const correctHash = await crypto.subtle.digest(
      { name: "SHA-256" },
      encoder.encode(env.ADMIN_PASSWORD)
    );

    const a = new Uint8Array(submittedHash);
    const b = new Uint8Array(correctHash);

    let difference = 0;

    for (let i = 0; i < a.length; i++) {
      difference |= a[i] ^ b[i];
    }

    if (difference !== 0) {
      return jsonResponse({
        error: "Correo o contraseña incorrectos."
      }, 401);
    }

    const expires = Math.floor(Date.now() / 1000) + 28800;

    const payload = base64url(
      encoder.encode(JSON.stringify({
        email,
        expires
      }))
    );

    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(env.ADMIN_PASSWORD),
      {
        name: "HMAC",
        hash: { name: "SHA-256" }
      },
      false,
      ["sign"]
    );

    const signature = await crypto.subtle.sign(
      "HMAC",
      key,
      encoder.encode(payload)
    );

    const session = payload + "." + base64url(signature);

    return jsonResponse(
      { success: true },
      200,
      {
        "Set-Cookie":
          "yado_session=" + session +
          "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800"
      }
    );

  } catch (error) {
    return jsonResponse({
      error: "Error interno al iniciar sesión. Revisa la configuración del servidor."
    }, 500);
  }
}
