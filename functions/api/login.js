function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export async function onRequestPost({ request, env }) {
  const origin = request.headers.get("Origin");
  const siteOrigin = new URL(request.url).origin;

  if (origin !== siteOrigin) {
    return new Response("No autorizado", { status: 403 });
  }

  if (!env.ADMIN_PASSWORD) {
    return new Response("Configuración incompleta", { status: 500 });
  }

  let data;
  try {
    data = await request.json();
  } catch {
    return new Response("Datos inválidos", { status: 400 });
  }

  const email = String(data.email || "").trim().toLowerCase();
  const password = String(data.password || "");

  if (email !== "yadovvs@gmail.com") {
    return new Response("Correo o contraseña incorrectos", { status: 401 });
  }

  const encoder = new TextEncoder();
  const submittedHash = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(password)
  );
  const correctHash = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(env.ADMIN_PASSWORD)
  );

  const a = new Uint8Array(submittedHash);
  const b = new Uint8Array(correctHash);
  let difference = 0;

  for (let i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }

  if (difference !== 0) {
    return new Response("Correo o contraseña incorrectos", {
      status: 401
    });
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
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(payload)
  );

  const session = `${payload}.${base64url(signature)}`;

  return new Response(JSON.stringify({ success: true }), {
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Set-Cookie": `yado_session=${session}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`
    }
  });
}
