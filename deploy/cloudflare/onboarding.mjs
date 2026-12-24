const home = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Get started with Tix</title>
<link rel="stylesheet" href="/v1/deployment/request.css">
<main>
<h1>Get started with Tix</h1>
<section>
<h2>Have a dashboard invitation?</h2>
<p><a href="/dashboard/">Pair this browser</a> for read-only access to the invited scope.
You don’t need a Nostr account. Open your private invitation link or enter the details
on the dashboard. Compare the browser fingerprint with the issuer before requesting approval.</p>
</section>
<section>
<h2>Need project access?</h2>
<p><a href="/v1/deployment/request">Create or connect a signing identity and request access</a>.
A project reviewer must approve your request.</p>
<p>Already approved? <a href="/passkeys">Set up a passkey</a> for sign-in.
Keep your Nostr signer for actions that need a signature.</p>
</section>
</main>
</html>`;

export function serve(request, assets) {
    if (request.method !== "GET" || request.url.includes("?") ||
        ["Authorization", "DPoP", "Tixology-Auth-Profile"].some(name => request.headers.has(name))) return;
    const {pathname} = new URL(request.url);
    let body = home;
    let type = "text/html; charset=utf-8";
    if (pathname !== "/") {
        if (!Object.hasOwn(assets, pathname)) return;
        const [mime, encoded] = assets[pathname];
        type = mime;
        body = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
    }
    return new Response(body, {headers: {
        "Content-Type": type,
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    }});
}
