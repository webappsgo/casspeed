# Progressive web app

CasSpeed serves `/manifest.json` and a build-stamped `/sw.js`. Both use `Cache-Control: no-cache` and an ETag containing the current build stamp, so browsers revalidate them without repeatedly downloading unchanged content. HTML pages carry the same build-stamp ETag while remaining `no-store`. Install prompts and update banners are progressive enhancements; the server-rendered pages and form submissions remain usable when JavaScript or service workers are unavailable.

The manifest includes PNG icons from 96 through 512 pixels, maskable 192 and 512 pixel variants, 16/32/48 pixel favicons, and a 180 pixel Apple touch icon. All static icon URLs carry the current build stamp. The maskable variants use a full-bleed background and keep the speedometer inside the central safe area.

The service worker requires HTTPS, except for browser localhost development. It precaches the build-stamped CSS, JavaScript, and app icon. Navigation requests are network-first and time out after eight seconds. On a network failure, the worker uses a matching cached public page or renders a translated offline page. API requests and cross-origin or non-GET requests bypass the worker.

Only anonymous `/server/about` and `/server/terms` responses are eligible for offline copies. Responses carry `X-Offline-Cache: public` only when they are successful HTML, contain no owner session, and have no query string. The worker stores those responses with their `Vary: Cookie, Accept-Language` metadata, so a different cookie or language cannot receive another variant. Authenticated pages and pages with their own forms are never cached. Cache-Control remains `no-store`; the internal response header is only a worker signal.

When a new build is found, the current worker remains active until the visitor accepts the update. The page then activates the waiting worker and reloads once. Old build caches are removed during activation; the translated offline strings cache is retained.
