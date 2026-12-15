




const CACHE_NAME = "cyber-shield-v2";

const APP_FILES = [
    "./",
    "./index.html",
    "./home.html",
    "./url-scanner.html",
    "./qr-scanner.html",
    "./message-scanner.html",
    "./history.html",
    "./safety-tips.html",
    "./emergency.html",
    "./style.css",
    "./manifest.json",
    "./icons/icon-192.png",
    "./icons/icon-512.png"
];


// INSTALL SERVICE WORKER

self.addEventListener("install", event => {

    event.waitUntil(

        caches.open(CACHE_NAME).then(cache => {

            return cache.addAll(APP_FILES);

        })

    );

    self.skipWaiting();

});


// ACTIVATE SERVICE WORKER

self.addEventListener("activate", event => {

    event.waitUntil(

        caches.keys().then(cacheNames => {

            return Promise.all(

                cacheNames

                    .filter(name =>
                        name.startsWith("cyber-shield-") &&
                        name !== CACHE_NAME
                    )

                    .map(name => caches.delete(name))

            );

        })

    );

    self.clients.claim();

});


// HANDLE NETWORK REQUESTS

self.addEventListener("fetch", event => {

    const request = event.request;

    // Only handle GET requests

    if (request.method !== "GET") {
        return;
    }

    const requestURL = new URL(request.url);

    // Ignore external websites and libraries

    if (requestURL.origin !== self.location.origin) {
        return;
    }


    // HTML PAGES: NETWORK FIRST

    if (request.mode === "navigate") {

        event.respondWith(

            fetch(request)

                .then(networkResponse => {

                    if (networkResponse && networkResponse.ok) {

                        const responseCopy = networkResponse.clone();

                        caches.open(CACHE_NAME).then(cache => {

                            cache.put(request, responseCopy);

                        });

                    }

                    return networkResponse;

                })

                .catch(async () => {

                    const cachedPage = await caches.match(request);

                    if (cachedPage) {
                        return cachedPage;
                    }

                    return caches.match("./index.html");

                })

        );

        return;

    }


    // OTHER LOCAL FILES: CACHE FIRST

    event.respondWith(

        caches.match(request).then(cachedResponse => {

            if (cachedResponse) {
                return cachedResponse;
            }

            return fetch(request).then(networkResponse => {

                if (networkResponse && networkResponse.ok) {

                    const responseCopy = networkResponse.clone();

                    caches.open(CACHE_NAME).then(cache => {

                        cache.put(request, responseCopy);

                    });

                }

                return networkResponse;

            });

        })

    );

});
