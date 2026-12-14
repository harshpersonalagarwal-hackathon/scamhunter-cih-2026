const SHELL_CACHE = "scamhunter-shell-v1";
const SHARE_CACHE = "scamhunter-share-v1";

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(SHELL_CACHE)
      .then((cache) =>
        cache.addAll(["./", "./manifest.webmanifest", "./icon.svg"]).catch(() => {}),
      ),
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method === "POST" && url.pathname.endsWith("/share-target")) {
    event.respondWith(
      (async () => {
        try {
          const form = await event.request.formData();
          const title = String(form.get("title") || "");
          const text = String(form.get("text") || "");
          const sharedUrl = String(form.get("url") || "");
          const file = form.get("file");
          const cache = await caches.open(SHARE_CACHE);
          const meta = JSON.stringify({
            title,
            text,
            url: sharedUrl,
            has_file: file instanceof File,
          });
          await cache.put(
            new Request("./__shared_meta"),
            new Response(meta, { headers: { "Content-Type": "application/json" } }),
          );
          if (file instanceof File) {
            await cache.put(
              new Request("./__shared_file"),
              new Response(file, {
                headers: {
                  "Content-Type": file.type || "application/octet-stream",
                  "X-Filename": encodeURIComponent(file.name || "shared-file"),
                },
              }),
            );
          }
        } catch {
          // Fall back to empty share-target navigation cleanly.
        }
        return Response.redirect("./share-target?shared=1", 303);
      })(),
    );
    return;
  }

  if (
    event.request.method === "GET" &&
    url.origin === self.location.origin &&
    !url.pathname.includes("/api/")
  ) {
    event.respondWith(
      fetch(event.request).catch(() =>
        caches.match(event.request).then((hit) => hit || caches.match("./")),
      ),
    );
  }
});
