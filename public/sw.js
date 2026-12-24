/* عقار الرياض: Web Push service worker */
self.addEventListener('install', event => {
  self.skipWaiting();
});
self.addEventListener('activate', event => {
  event.waitUntil(self.clients.claim());
});
self.addEventListener('push', event => {
  event.waitUntil((async () => {
    let data = {};
    try { data = event.data ? event.data.json() : {}; } catch (_) {}
    if (data.expiresAt && Date.now() > Number(data.expiresAt) * 1000) return;
    await self.registration.showNotification(data.title || 'مكالمة واردة | عقار الرياض', {
      body: data.body || 'هناك مكالمة واردة إليك.',
      icon: '/favicon.svg',
      badge: '/favicon.svg',
      tag: 'aqaar-incoming-call',
      renotify: true,
      requireInteraction: false,
      vibrate: [600, 180, 600, 700],
      data: { url: data.url || '/?incomingCall=1', callId: data.callId || '' }
    });
  })());
});
self.addEventListener('notificationclick', event => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || '/?incomingCall=1', self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of windows) {
      if (client.url.startsWith(self.location.origin) && 'focus' in client) {
        await client.focus();
        if ('navigate' in client) await client.navigate(target);
        return;
      }
    }
    await self.clients.openWindow(target);
  })());
});
