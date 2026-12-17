// Count-up animation for [data-count] elements.
document.querySelectorAll('[data-count]').forEach(el => {
  const target = parseInt(el.dataset.count, 10) || 0;
  if (target === 0) {
    el.textContent = '0';
    return;
  }
  const dur = 1200;
  const start = performance.now();
  const step = (now) => {
    const t = Math.min(1, (now - start) / dur);
    const eased = 1 - Math.pow(1 - t, 3);
    const v = Math.round(target * eased);
    el.textContent = v.toLocaleString();
    if (t < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
});

// OTP input: auto-format as "XXX XXX"
const codeInput = document.getElementById('code');
if (codeInput) {
  codeInput.addEventListener('input', (e) => {
    const raw = e.target.value.replace(/\D/g, '').slice(0, 6);
    e.target.value = raw.length > 3 ? raw.slice(0, 3) + ' ' + raw.slice(3) : raw;
  });
  codeInput.addEventListener('paste', (e) => {
    e.preventDefault();
    const text = (e.clipboardData || window.clipboardData).getData('text');
    const digits = text.replace(/\D/g, '').slice(0, 6);
    e.target.value = digits.length > 3 ? digits.slice(0, 3) + ' ' + digits.slice(3) : digits;
  });
}

// Copy buttons
document.querySelectorAll('.copy-btn').forEach(btn => {
  btn.addEventListener('click', async () => {
    const sel = btn.dataset.copy;
    const el = sel && document.querySelector(sel);
    if (!el) return;
    try {
      await navigator.clipboard.writeText(el.textContent.trim());
      const orig = btn.textContent;
      btn.textContent = 'Copied';
      btn.classList.add('copied');
      setTimeout(() => {
        btn.textContent = orig;
        btn.classList.remove('copied');
      }, 1500);
    } catch (e) {
      // fallback — select the text
      const range = document.createRange();
      range.selectNodeContents(el);
      window.getSelection().removeAllRanges();
      window.getSelection().addRange(range);
    }
  });
});
