{{flutter_js}}
{{flutter_build_config}}

// WebKit 26 can leave CanvasKit frames blank after viewport changes.
// Use Flutter's supported software rasterizer on Apple WebKit only.
// Other engines retain the default renderer; no auth, network or cache policy changes.
const IAMINA_APPLE_WEBKIT =
  navigator.vendor === 'Apple Computer, Inc.' &&
  /AppleWebKit\//.test(navigator.userAgent);
if (IAMINA_APPLE_WEBKIT) {
  _flutter.loader.load({config: {canvasKitForceCpuOnly: true}});
} else {
  _flutter.loader.load();
}

const IAMINA_HOSTED_REVIEW =
  window.location.hostname === 'iamina-review.vercel.app' ||
  (window.location.hostname.startsWith('iamina-review-') &&
    window.location.hostname.endsWith('.vercel.app'));

const cleanupHostedReviewCaches = async () => {
  try {
    const registrations = await navigator.serviceWorker.getRegistrations();
    await Promise.all(
      registrations
        .filter((registration) =>
          registration.scope.startsWith(window.location.origin),
        )
        .map((registration) => registration.unregister()),
    );
  } catch (error) {
    console.warn('IAMINA hosted-review service worker cleanup failed', error);
  }

  try {
    const names = await caches.keys();
    await Promise.all(
      names
        .filter((name) => name.startsWith('iamina-app-shell-'))
        .map((name) => caches.delete(name)),
    );
  } catch (error) {
    console.warn('IAMINA hosted-review cache cleanup failed', error);
  }
};

if ('serviceWorker' in navigator) {
  if (IAMINA_HOSTED_REVIEW) {
    // Hosted Vercel is the dev/test surface. Do not preserve an offline shell
    // between deployments because it can hide the current candidate.
    cleanupHostedReviewCaches();
  } else {
    const registerIaminaServiceWorker = () => {
      // The script URL remains stable across releases. The browser's normal
      // registration/update algorithm detects changed worker bytes.
      navigator.serviceWorker
        .register('iamina_service_worker.js', {
          scope: './',
          updateViaCache: 'none',
        })
        .then((registration) => {
          if (registration && registration.active) {
            return registration.update();
          }
        })
        .catch((error) => {
          console.warn('IAMINA service worker registration failed', error);
        });
    };

    if (document.readyState === 'complete') {
      registerIaminaServiceWorker();
    } else {
      window.addEventListener('load', registerIaminaServiceWorker, { once: true });
    }
  }
}
