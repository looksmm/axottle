// Several native screens poll the same read endpoints on fixed intervals. A
// slow read must finish before the next tick starts another identical request.
function panelReads(fetcher, page = document, now = Date.now) {
  const running = new Map(), emptyUntil = new Map(), visited = new Set();
  const campaign = /^\/api\/v1\/agent\/(cloud-init-campaign|fleet-enrollment)$/;
  const snapshot = /^\/api\/v1\/(nodes(?:\/[\w-]+(?:\/(?:agent|network|selfsteal|suppression|recipes\/latest))?)?|health\/(summary|incidents))$/;
  let generation = 0;
  function reset() {
    generation++;
    emptyUntil.clear();
    visited.clear();
    for (const job of running.values()) job.wake?.();
    running.clear();
  }
  return function(input, init = {}) {
    init = init || {};
    if (typeof input !== 'string' && !(input instanceof URL)) return fetcher(input, init);
    const url = new URL(input, location.href);
    const method = (init.method || 'GET').toUpperCase();
    if (url.origin !== location.origin) return fetcher(input, init);
    if (method !== 'GET') {
      if (!url.pathname.startsWith('/api/v1/')) return fetcher(input, init);
      reset();
      const request = fetcher(input, init);
      if (/^\/api\/v1\/(auth\/|agent\/(?:cloud-init-campaign|fleet-enrollment))/.test(url.pathname)) {
        return request.finally(reset);
      }
      return request;
    }
    const enrollment = campaign.test(url.pathname);
    if (!(enrollment || snapshot.test(url.pathname)) || init.body || init.integrity ||
        init.keepalive || init.redirect && init.redirect !== 'follow' ||
        init.mode && !['cors','same-origin'].includes(init.mode)) return fetcher(input, init);
    const headers = new Headers(init.headers);
    if ([...headers.keys()].some(h => !['accept','content-type','x-axottle-project'].includes(h))) return fetcher(input, init);
    const key = JSON.stringify([url.href, location.pathname, [...headers], init.credentials, init.cache, init.mode, init.referrer, init.referrerPolicy]);
    const signal = init.signal;
    if (signal?.aborted) return Promise.reject(signal.reason);
    let job = running.get(key);
    if (!job) {
      const current = generation, ctl = new AbortController();
      job = {ctl, count:0};
      const entry = job;
      const delay = enrollment && !url.search && /^\/new\/nodes\/?$/.test(location.pathname) && !page.querySelector('[role=dialog]')
        ? Math.max(0, (emptyUntil.get(key) || 0) - now()) : 0;
      const hidden = !enrollment && page.hidden && visited.has(key);
      const gate = delay || hidden ? new Promise(resolve => {
        const wake = () => {
          clearTimeout(timer);
          page.removeEventListener('visibilitychange', visible);
          ctl.signal.removeEventListener('abort', wake);
          entry.wake = null;
          resolve();
        };
        const visible = () => { if (!page.hidden) wake(); };
        const timer = setTimeout(wake, delay || 20000);
        entry.wake = wake;
        page.addEventListener('visibilitychange', visible);
        ctl.signal.addEventListener('abort', wake, {once:true});
      }) : Promise.resolve();
      const originList = url.pathname==='/api/v1/nodes' && /^\/new\/nodes\/?$/.test(location.pathname);
      const leaveList = () => ctl.abort();
      if(originList)page.addEventListener('axottle-directory-open',leaveList,{once:true});
      running.set(key, entry);
      entry.result = gate.then(() => {
        ctl.signal.throwIfAborted();
        if (generation === current && !enrollment) {
          if (visited.size >= 32) visited.clear();
          visited.add(key);
        }
        const badge=(url.pathname==='/api/v1/health/summary'&&!url.search) ||
          (url.pathname==='/api/v1/health/incidents'&&['?since=24h&limit=100','?limit=100&since=24h'].includes(url.search));
        if(badge && headers.has('x-axottle-project') && !/^\/new\/health(?:\/|$)/.test(location.pathname) &&
           !page.querySelector('[role=dialog],dialog[open],[role=menu]') && !init.referrer && !init.referrerPolicy && init.cache!=='reload'){
          const pollingHeaders=new Headers(headers);
          pollingHeaders.set('X-Axottle-Health-Poll','1');
          return fetcher(input,{...init,headers:pollingHeaders,referrerPolicy:'origin',signal:ctl.signal});
        }
        return fetcher(input, {...init, signal:ctl.signal});
      }).then(async response => {
        if (enrollment && !url.search && generation === current) {
          emptyUntil.delete(key);
          // Keep the scheduling timestamp only. Every batch gets a fresh,
          // authenticated response, including when a campaign has just started.
          if (response.ok && response.headers.get('content-type')?.includes('application/json')) {
            try {
              const data = await response.clone().json();
              if (generation === current && data && Object.keys(data).length === 1 && data.campaign === null) {
                if (emptyUntil.size >= 16) emptyUntil.clear();
                emptyUntil.set(key, now() + 20000);
              }
            } catch {}
          }
        }
        return response;
      }).finally(() => {
        if(originList)page.removeEventListener('axottle-directory-open',leaveList);
        if (running.get(key) === entry) running.delete(key);
      });
    }
    const entry = job;
    entry.count++;
    return new Promise((resolve, reject) => {
      const abort = () => {
        if (--entry.count === 0) {
          if (running.get(key) === entry) running.delete(key);
          entry.ctl.abort();
        }
        reject(signal.reason);
      };
      signal?.addEventListener('abort', abort, {once:true});
      entry.result.then(response => {
        if (signal?.aborted) return;
        const remaining = --entry.count;
        resolve(remaining > 0 ? response.clone() : response);
      }, reject).finally(() => signal?.removeEventListener('abort', abort));
    });
  };
}
