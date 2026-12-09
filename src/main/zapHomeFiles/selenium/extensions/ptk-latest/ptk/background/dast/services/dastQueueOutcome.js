// Diagnostic projection only. Never include host, query, headers or body.
const STATIC_SEGMENTS = new Set(['profile', 'search', 'login', 'basket', 'rest', 'api', 'products', 'user', 'whoami'])

export function dastQueuePathTemplate(url) {
    try {
        const path = new URL(String(url || '')).pathname
        const segments = path.split('/').filter(Boolean).slice(0, 4)
        return segments.length ? '/' + segments.map(segment => {
            const lower = segment.toLowerCase()
            if (STATIC_SEGMENTS.has(lower)) return lower
            if (/^\d+$/.test(segment)) return ':id'
            return ':segment'
        }).join('/') : '/'
    } catch { return '/:unknown' }
}

export function dastQueueRequestType(response) {
    const type = String(response?.type || response?.responseType || '').toLowerCase()
    return ['main_frame', 'sub_frame', 'xmlhttprequest', 'script', 'other'].includes(type) ? type : 'other'
}
