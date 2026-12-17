import { BUILTIN_THREAT_FEEDS, syncLiveThreatFeeds } from '../src/utils/liveThreatFeedsServer.js';

export default async function handler(req: any, res: any) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  const url = req.url || '';
  if (url.includes('catalog')) {
    return res.status(200).json({ feeds: BUILTIN_THREAT_FEEDS });
  }
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : req.body || {};
    const { enabledSources, customFeedUrls, limitPerSource } = body;
    const result = await syncLiveThreatFeeds({
      enabledSources: Array.isArray(enabledSources) ? enabledSources.slice(0, 12).map(String) : undefined,
      customFeedUrls: Array.isArray(customFeedUrls)
        ? customFeedUrls
            .slice(0, 5)
            .filter((c: any) => c && typeof c.url === 'string' && c.url.length <= 500)
            .map((c: any) => ({ name: String(c.name || '').slice(0, 80), url: String(c.url || '').slice(0, 500) }))
        : undefined,
      limitPerSource: typeof limitPerSource === 'number' ? limitPerSource : 10,
    });
    return res.status(200).json(result);
  } catch {
    return res.status(500).json({ error: 'فشل مزامنة تغذيات التهديدات المفتوحة.' });
  }
}
