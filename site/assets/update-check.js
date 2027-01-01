(function () {
  'use strict';
  var root = document.querySelector('[data-kwaf-update-check]');
  if (!root) return;
  var current = root.getAttribute('data-current-version') || '';
  var status = root.querySelector('[data-update-status]');
  var link = root.querySelector('[data-update-link]');
  if (!status || !link) return;
  status.textContent = '正在检查…';
  fetch('https://api.github.com/repos/cocode-kumastudio/KWAF/releases/latest', {
    headers: {Accept: 'application/vnd.github+json'},
    cache: 'no-store'
  }).then(function (response) {
    if (!response.ok) throw new Error('GitHub API HTTP ' + response.status);
    return response.json();
  }).then(function (release) {
    var latest = String(release.tag_name || '').replace(/^v/, '');
    if (!/^\d+\.\d+\.\d+$/.test(latest)) throw new Error('Release version unavailable');
    var currentParts = current.split('.').map(Number);
    var latestParts = latest.split('.').map(Number);
    var newer = latestParts.some(function (part, i) {
      return part > (currentParts[i] || 0) && latestParts.slice(0, i).every(function (n, j) { return n === (currentParts[j] || 0); });
    });
    status.textContent = newer ? '有新版本：v' + latest : '已是最新版本：v' + current;
    link.href = release.html_url || 'https://github.com/cocode-kumastudio/KWAF/releases';
    link.hidden = !newer;
  }).catch(function () {
    status.textContent = '暂时无法检查更新';
    link.hidden = true;
  });
})();
