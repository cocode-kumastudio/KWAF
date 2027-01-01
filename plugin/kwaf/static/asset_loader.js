(function () {
  var VER = window.KWAF_ASSET_VER || '0';
  var FILES = ['three.min.js', 'earth_data.js', 'country_data.js', 'screen.js'];
  var CHUNK = 65536;
  var CONCURRENCY = 5;
  var REQ_TIMEOUT = 20000;
  var CACHE_NAME = 'kwaf-bigscreen-assets-v2';
  var state = { status: 'loading', err: '', loadedChunks: 0, totalChunks: 0 };
  var waiters = [];

  window.kwafBigScreenAssetState = state;

  function onReady(cb) {
    if (state.status === 'ready') cb(true);
    else waiters.push(cb);
  }

  function notify(ok) {
    state.status = ok ? 'ready' : 'error';
    var list = waiters.slice();
    waiters = [];
    list.forEach(function (cb) { try { cb(ok); } catch (e) {} });
  }

  function loadScriptUrl(src) {
    return new Promise(function (resolve, reject) {
      var s = document.createElement('script');
      s.src = src;
      s.async = false;
      s.onload = function () { resolve(); };
      s.onerror = function () { reject(new Error('script load failed: ' + src)); };
      document.head.appendChild(s);
    });
  }

  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

  function cacheKey(name) {
    return window.location.origin + '/kwaf/__screen_asset_cache__/' + name + '?v=' + VER + (name === 'screen.js' ? '&ui=2' : '');
  }

  function fetchWithTimeout(url, opts, ms) {
    var ctrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
    var timer = null;
    if (ctrl) {
      opts.signal = ctrl.signal;
      timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, ms);
    }
    return fetch(url, opts).then(function (r) {
      if (timer) clearTimeout(timer);
      return r;
    }, function (err) {
      if (timer) clearTimeout(timer);
      throw err;
    });
  }

  function fetchRangeOnce(url, start, end) {
    return fetchWithTimeout(url, {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Range': 'bytes=' + start + '-' + end, 'x-http-token': window.KWAF_CSRF || '' }
    }, REQ_TIMEOUT).then(function (r) {
      return r.arrayBuffer().then(function (buf) {
        if (r.status === 206) return { part: buf };
        if (r.status === 200) return { full: buf };
        throw new Error('HTTP ' + r.status);
      });
    });
  }

  function fetchRangeRetry(url, start, end) {
    var attempt = 0;
    function run() {
      attempt++;
      return fetchRangeOnce(url, start, end).then(function (res) {
        var buf = res.full || res.part;
        if (res.full || buf.byteLength === (end - start + 1)) return res;
        if (attempt >= 5) throw new Error('chunk size mismatch');
        return sleep(300 * attempt).then(run);
      }, function (err) {
        if (attempt >= 5) throw err;
        return sleep(400 * attempt).then(run);
      });
    }
    return run();
  }

  function fetchFileChunks(name, jobs, results) {
    var url = '/kwaf/static/' + name + '?v=' + VER;
    return fetchWithTimeout(url, {
      method: 'GET', credentials: 'same-origin', cache: 'no-store',
      headers: { 'Range': 'bytes=0-0', 'x-http-token': window.KWAF_CSRF || '' }
    }, REQ_TIMEOUT).then(function (r) {
      var cr = r.headers.get('Content-Range') || '';
      var m = /\/(\d+)\s*$/.exec(cr);
      if (r.status === 200 && !m) {
        return r.arrayBuffer().then(function (buf) { return buf; });
      }
      return r.arrayBuffer().then(function () {
        var total = m ? parseInt(m[1], 10) : 0;
        if (!total) return fetchRangeRetry(url, 0, 1048575).then(function (res) { return res.full || res.part; });
        for (var s = 0; s < total; s += CHUNK) {
          var e = Math.min(total - 1, s + CHUNK - 1);
          jobs.push({ url: url, s: s, e: e, total: total, bucket: results, key: name });
          state.totalChunks++;
        }
        return null;
      });
    });
  }

  function runPool(jobs) {
    var idx = 0;
    function worker() {
      if (idx >= jobs.length) return Promise.resolve();
      var job = jobs[idx++];
      return fetchRangeRetry(job.url, job.s, job.e).then(function (res) {
        if (res.full) {
          job.bucket.__full = res.full;
        } else if (!job.bucket.__full) {
          job.bucket[job.s] = new Uint8Array(res.part);
        }
        state.loadedChunks++;
      }).then(worker);
    }
    var ws = [];
    for (var i = 0; i < CONCURRENCY; i++) ws.push(worker());
    return Promise.all(ws);
  }

  function assemble(name, bucket, totalHint) {
    var full = bucket.__full;
    if (full) return Promise.resolve(new Uint8Array(full));
    var offsets = Object.keys(bucket).map(Number).sort(function (a, b) { return a - b; });
    if (!offsets.length) return Promise.resolve(new Uint8Array(0));
    var total = 0;
    offsets.forEach(function (k) { total = Math.max(total, k + bucket[k].length); });
    var out = new Uint8Array(total);
    offsets.forEach(function (k) { out.set(bucket[k], k); });
    return Promise.resolve(out);
  }

  function isValidJs(buf) {
    if (!buf || buf.byteLength < 200) return false;
    var head = new TextDecoder('utf-8').decode(buf.subarray(0, Math.min(buf.byteLength, 300)));
    return head.replace(/^[\s\uFEFF]+/, '').charAt(0) !== '<';
  }

  function getFromCache(cache, name) {
    if (!cache) return Promise.resolve(null);
    return cache.match(cacheKey(name)).then(function (resp) {
      if (!resp) return null;
      return resp.arrayBuffer();
    }).then(function (buf) {
      return isValidJs(buf) ? buf : null;
    }).catch(function () { return null; });
  }

  function putToCache(cache, name, buf) {
    if (!cache || !window.caches) return Promise.resolve();
    return cache.put(cacheKey(name), new Response(buf.slice(0), {
      headers: { 'Content-Type': 'text/javascript; charset=utf-8' }
    })).catch(function () {});
  }

  function startLoad() {
    if (!window.fetch || !window.Uint8Array) {
      var chain = Promise.resolve();
      FILES.forEach(function (f) { chain = chain.then(function () { return loadScriptUrl('/kwaf/static/' + f); }); });
      chain.then(function () { notify(true); }, function () { notify(false); });
      return;
    }

    var cachePromise = ('caches' in window) ? caches.open(CACHE_NAME).catch(function () { return null; }) : Promise.resolve(null);

    cachePromise.then(function (cache) {
      return Promise.all(FILES.map(function (f) { return getFromCache(cache, f); })).then(function (cachedList) {
        var allHit = cachedList.every(function (b) { return !!b && b.byteLength > 1000; });
        if (allHit) return cachedList;

        var jobs = [];
        var buckets = {};
        var probes = FILES.map(function (f, i) {
          if (cachedList[i]) {
            buckets[f] = cachedList[i];
            return Promise.resolve();
          }
          buckets[f] = {};
          return fetchFileChunks(f, jobs, buckets[f]);
        });
        return Promise.all(probes).then(function (probedBufs) {
          probedBufs.forEach(function (buf, i) {
            if (buf && !buckets[FILES[i]].__full && buf.byteLength) buckets[FILES[i]].__full = buf;
          });
          return runPool(jobs).then(function () {
            return Promise.all(FILES.map(function (f) { return assemble(f, buckets[f]); })).then(function (bufs) {
              bufs.forEach(function (buf, i) {
                if (!isValidJs(buf)) throw new Error('invalid content for ' + FILES[i]);
                putToCache(cache, FILES[i], buf);
              });
              return bufs;
            });
          });
        });
      });
    }).then(function (bufs) {
      var urls = bufs.map(function (u8) {
        var blob = new Blob([u8], { type: 'text/javascript' });
        return URL.createObjectURL(blob);
      });
      return Promise.all([
        loadScriptUrl(urls[0]),
        loadScriptUrl(urls[1]),
        loadScriptUrl(urls[2])
      ]).then(function () { return loadScriptUrl(urls[3]); });
    }).then(function () {
      notify(true);
    }).catch(function (err) {
      state.err = String(err && err.message || err);
      notify(false);
    });
  }

  window.openBigScreen = function () {
    if (typeof toast === 'function') toast('3D 大屏组件加载中，就绪后自动打开...', 'ok');
    onReady(function (ok) {
      if (ok && typeof window.__kwafRealOpenBigScreen === 'function') {
        window.__kwafRealOpenBigScreen();
      } else if (typeof toast === 'function') {
        toast('3D 组件加载失败，请刷新页面重试', 'err');
      }
    });
  };

  setTimeout(startLoad, 120);
})();
