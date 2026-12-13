// Free Domain Security Check: sends the domain to check.php and shows the result.
// All text from the server is inserted with textContent (never as HTML).
(function () {
  const form = document.getElementById('check-form');
  if (!form) return;
  const input = document.getElementById('check-domain');
  const button = form.querySelector('button');
  const out = document.getElementById('check-result');
  const labels = { pass: 'Good', warn: 'Improve', fail: 'Risk', info: 'Note' };
  const marks = { pass: '✓', warn: '!', fail: '✕', info: 'i' };

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text) e.textContent = text;
    return e;
  }

  function show(data) {
    out.textContent = '';
    const head = el('div', 'score-head');
    const g = el('div', 'grade grade-' + data.grade, data.grade);
    g.setAttribute('aria-label', 'Grade ' + data.grade);
    const txt = el('div');
    txt.appendChild(el('h3', '', data.domain + ': ' + data.score + ' / 100'));
    const fails = data.checks.filter((c) => c.status === 'fail').length;
    const warns = data.checks.filter((c) => c.status === 'warn').length;
    txt.appendChild(el('p', '', fails + ' risk' + (fails === 1 ? '' : 's') + ' and ' + warns + ' item' + (warns === 1 ? '' : 's') + ' to improve. Checked ' + new Date(data.checked_at).toLocaleString() + '.'));
    head.append(g, txt);
    out.appendChild(head);

    let group = '';
    let list = null;
    data.checks.forEach((c) => {
      if (c.group !== group) {
        group = c.group;
        out.appendChild(el('p', 'check-group', group === 'Email' ? 'Email protection' : 'Website protection'));
        list = el('ul', 'check-list');
        out.appendChild(list);
      }
      const li = el('li', 'check-item st-' + c.status);
      const dot = el('span', 'check-dot', marks[c.status] || 'i');
      dot.setAttribute('aria-hidden', 'true');
      const body = el('div');
      const name = el('strong', '', c.name + ' — ' + (labels[c.status] || ''));
      body.append(name, el('p', '', c.detail));
      if (c.fix) body.appendChild(el('p', 'fix', 'Fix: ' + c.fix));
      li.append(dot, body);
      list.appendChild(li);
    });

    const cta = el('div', 'tool-cta');
    cta.appendChild(el('p', '', data.score >= 90
      ? 'A strong result. Email and website are only part of the picture: ask us about a full assessment.'
      : 'Want help fixing these? We can fix the email and website items, usually within days, and check the rest of your company too.'));
    const a = el('a', 'btn-primary', 'Get help fixing this');
    a.href = 'https://farsec.com.pk/contact.html';
    cta.appendChild(a);
    out.appendChild(cta);
    out.appendChild(el('p', 'tool-hint', 'This free check reads public DNS records and makes one normal request to your homepage. It does not test for hidden flaws: for that you need a penetration test.'));
    out.focus();
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const domain = input.value.trim();
    if (!domain) return;
    button.disabled = true;
    const old = button.textContent;
    button.textContent = 'Checking…';
    out.textContent = '';
    out.appendChild(el('p', 'tool-hint', 'Checking ' + domain + '. This takes up to 20 seconds.'));
    try {
      const res = await fetch('check.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.checks) throw new Error(data.error || 'The check could not run. Please try again.');
      show(data);
    } catch (err) {
      out.textContent = '';
      const p = el('p', 'form-status', err.message);
      p.dataset.kind = 'error';
      out.appendChild(p);
    } finally {
      button.disabled = false;
      button.textContent = old;
    }
  });

  const q = new URLSearchParams(location.search).get('domain');
  if (q) { input.value = q; form.requestSubmit(); }
})();
