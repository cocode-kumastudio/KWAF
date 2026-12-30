/* KWAF 官网交互脚本 */
(function () {
  'use strict';

  /* ---------- 移动端导航 ---------- */
  var nav = document.getElementById('nav');
  var toggle = document.getElementById('navToggle');
  if (nav && toggle) {
    toggle.addEventListener('click', function () {
      var open = nav.classList.toggle('open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    nav.addEventListener('click', function (e) {
      if (e.target.closest('.nav-links a')) {
        nav.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      }
    });
  }

  /* ---------- 复制命令 ---------- */
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.select();
      ta.setSelectionRange(0, ta.value.length);
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      ok ? resolve() : reject(new Error('copy failed'));
    });
  }

  document.querySelectorAll('[data-copy]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var sel = btn.getAttribute('data-copy');
      var src = document.querySelector(sel);
      if (!src) return;
      var text = src.innerText.replace(/ /g, ' ').trim();
      var label = btn.querySelector('span');
      var original = label ? label.textContent : '';

      copyText(text).then(function () {
        if (label) label.textContent = '已复制';
        btn.classList.add('ok');
      }).catch(function () {
        if (label) label.textContent = '复制失败';
      }).then(function () {
        setTimeout(function () {
          if (label) label.textContent = original;
          btn.classList.remove('ok');
        }, 1800);
      });
    });
  });

  /* ---------- 部署选项卡 ---------- */
  var tabs = document.getElementById('deployTabs');
  if (tabs) {
    tabs.addEventListener('click', function (e) {
      var btn = e.target.closest('.tab');
      if (!btn) return;
      var group = btn.parentElement;
      group.querySelectorAll('.tab').forEach(function (t) { t.classList.remove('active'); });
      btn.classList.add('active');
      var wrap = group.closest('.deploy-grid') || document;
      wrap.querySelectorAll('.tab-panel').forEach(function (p) { p.classList.remove('active'); });
      var panel = document.getElementById(btn.getAttribute('data-tab'));
      if (panel) panel.classList.add('active');
    });
  }

  /* ---------- 滚动进场动画 ---------- */
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var targets = document.querySelectorAll('.card, .stat, .matrix-row, .sec-item, .step, .arch-node, .side-card');

  if (reduce || !('IntersectionObserver' in window)) {
    targets.forEach(function (el) { el.style.opacity = '1'; el.style.transform = 'none'; });
  } else {
    targets.forEach(function (el, i) {
      el.style.opacity = '0';
      el.style.transform = 'translateY(14px)';
      el.style.transition = 'opacity .55s ease, transform .55s ease';
      el.style.transitionDelay = ((i % 4) * 55) + 'ms';
    });

    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.style.opacity = '1';
          entry.target.style.transform = 'none';
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -60px 0px' });

    targets.forEach(function (el) { io.observe(el); });
  }

  /* ---------- 导航高亮 ---------- */
  var links = Array.prototype.slice.call(document.querySelectorAll('.nav-links a[href^="#"]'));
  var sections = links
    .map(function (a) { return document.querySelector(a.getAttribute('href')); })
    .filter(Boolean);

  if (sections.length && 'IntersectionObserver' in window) {
    var spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        links.forEach(function (a) {
          a.style.color = a.getAttribute('href') === '#' + entry.target.id ? '#e2e8f0' : '';
          a.style.background = a.getAttribute('href') === '#' + entry.target.id ? 'rgba(56,189,248,.12)' : '';
        });
      });
    }, { rootMargin: '-45% 0px -50% 0px' });
    sections.forEach(function (s) { spy.observe(s); });
  }
})();
