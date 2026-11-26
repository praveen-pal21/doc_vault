// Minimal service worker so the app can be installed on Android.
// It deliberately caches NOTHING: documents and app code always come fresh
// from the server, and no decrypted data is ever stored on the phone.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));
