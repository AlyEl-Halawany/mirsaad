/* Mirsaad console behaviour.
   The socket carries real work: a hit, an escalation, a playbook step and an approval all arrive
   here. When one does, the page re-reads its own markup instead of keeping a second copy of every
   row in JavaScript, so what you see after an event is what a reload would show. */

(() => {
  const state = { connection: null, pending: null };

  const toast = (message) => {
    let el = document.querySelector('.toast');
    if (!el) {
      el = document.createElement('div');
      el.className = 'toast';
      document.body.appendChild(el);
    }
    el.textContent = message;
    el.classList.add('show');
    window.clearTimeout(el._timer);
    el._timer = window.setTimeout(() => el.classList.remove('show'), 4200);
  };

  const refreshRegions = () => {
    window.clearTimeout(state.pending);
    state.pending = window.setTimeout(async () => {
      const regions = document.querySelectorAll('[data-live-region]');
      if (!regions.length) {
        return;
      }
      try {
        const response = await fetch(window.location.pathname + window.location.search, { headers: { 'x-live-refresh': '1' } });
        const text = await response.text();
        const doc = new DOMParser().parseFromString(text, 'text/html');
        regions.forEach((region) => {
          const fresh = doc.querySelector(`[data-live-region="${region.dataset.liveRegion}"]`);
          if (fresh) {
            region.innerHTML = fresh.innerHTML;
            region.classList.add('just-updated');
          }
        });
      } catch {
        /* a console that cannot refresh is still readable */
      }
    }, 450);
  };

  const appendSignal = (event) => {
    const stream = document.getElementById('live-stream');
    if (!stream) {
      return;
    }
    const item = document.createElement('li');
    item.className = 'fresh';
    const time = new Date(event.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const title = document.createElement('div');
    title.className = 'feed-title';
    title.textContent = event.title;
    const meta = document.createElement('div');
    meta.className = 'feed-meta';
    meta.textContent = `${time} · ${event.type} · ${event.detail}`;
    item.append(title, meta);
    stream.prepend(item);
    while (stream.children.length > 14) {
      stream.lastElementChild.remove();
    }
  };

  const post = async (url, body) => {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    let payload = {};
    try {
      payload = await response.json();
    } catch {
      payload = {};
    }
    if (!response.ok) {
      throw new Error(payload.error || payload.reason || `request failed with ${response.status}`);
    }
    return payload;
  };

  const wireSocket = async () => {
    const dot = document.getElementById('live-dot');
    const label = document.getElementById('live-label');
    if (typeof signalR === 'undefined') {
      if (label) { label.textContent = 'no socket'; }
      return;
    }

    const connection = new signalR.HubConnectionBuilder()
      .withUrl('/hubs/live')
      .withAutomaticReconnect([0, 2000, 5000, 10000])
      .build();

    connection.on('mirsaad.event', (event) => {
      appendSignal(event);
      refreshRegions();
    });

    connection.onreconnecting(() => {
      if (dot) { dot.classList.remove('on'); }
      if (label) { label.textContent = 'reconnecting'; }
    });

    connection.onreconnected(() => {
      if (dot) { dot.classList.add('on'); }
      if (label) { label.textContent = 'live'; }
      refreshRegions();
    });

    try {
      await connection.start();
      if (dot) { dot.classList.add('on'); }
      if (label) { label.textContent = 'live'; }
      state.connection = connection;
    } catch {
      if (label) { label.textContent = 'socket down'; }
    }
  };

  const wireActions = () => {
    document.addEventListener('click', async (event) => {
      const target = event.target.closest('[data-action]');
      if (!target) {
        return;
      }

      event.preventDefault();
      const action = target.dataset.action;

      try {
        if (action === 'detonate') {
          target.disabled = true;
          const result = await post(`/api/detonate/${target.dataset.tokenId}`);
          toast(result.accepted
            ? `Hit recorded${result.incident ? ' on ' + result.incident : ''} (${result.severity})`
            : result.reason);
          refreshRegions();
        }

        if (action === 'approve' || action === 'reject') {
          const runId = target.dataset.runId;
          const body = action === 'reject'
            ? { reason: document.getElementById('reject-reason')?.value || 'declined by responder' }
            : undefined;
          const result = await post(`/api/playbook-runs/${runId}/${action}`, body);
          toast(`Playbook run ${String(result.status || '').toLowerCase()}`);
          refreshRegions();
        }

        if (action === 'transition') {
          let status = target.dataset.status;
          let reason = target.dataset.reason;
          const picker = document.getElementById('transition-select');
          if (picker && picker.value) {
            const parts = picker.value.split('|');
            status = parts[0];
            reason = parts[1];
          }
          const result = await post(`/api/incidents/${target.dataset.incidentId}/transition`, { status, reason });
          toast(`Incident is now ${result.status}`);
          refreshRegions();
        }

        if (action === 'seal') {
          const result = await post(`/api/incidents/${target.dataset.incidentId}/seal`);
          toast(`Sealed at ${String(result.manifestRoot).slice(0, 16)}...`);
          refreshRegions();
        }
      } catch (error) {
        toast(error.message);
      } finally {
        target.disabled = false;
      }
    });

    const form = document.querySelector('[data-create-token]');
    if (form) {
      form.addEventListener('submit', async (event) => {
        event.preventDefault();
        const data = new FormData(form);
        const body = {
          campaignId: data.get('campaignId'),
          assetId: data.get('assetId'),
          kind: data.get('kind'),
          label: data.get('label'),
          severity: data.get('severity'),
          placement: data.get('placement')
        };
        try {
          const result = await post('/api/tokens', body);
          const panel = document.getElementById('planted-token');
          if (panel) {
            panel.hidden = false;
            document.getElementById('planted-identifier').textContent = result.display;
            document.getElementById('planted-secret').textContent = result.secret || '(nothing to reveal: this kind carries no secret)';
            document.getElementById('planted-tag').textContent = result.tag;
            document.getElementById('planted-fingerprint').textContent = result.fingerprint;
          }
          toast('Token planted and armed');
        } catch (error) {
          toast(error.message);
        }
      });
    }
  };

  document.addEventListener('DOMContentLoaded', () => {
    wireSocket();
    wireActions();
  });
})();
