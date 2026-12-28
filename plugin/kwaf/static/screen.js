(function () {
  var built = false;
  var overlay = null;
  var pollTimer = null;
  var clockTimer = null;
  var rafId = 0;
  var isOpen = false;
  var demoMode = false;
  var autoRotate = true;
  var globeReady = false;
  var globeInitTries = 0;

  var three = null;
  var rotY = 0;
  var rotX = 0.24;
  var targetRotY = null;
  var targetRotX = 0.24;
  var cameraZ = 3.05;
  var dragging = false;
  var lastPX = 0, lastPY = 0;
  var serverLL = { label: '中国香港', lat: 22.2783, lon: 114.1747 };
  var lastMaxEventID = 0;
  var seenFeedIDs = {};
  var feedCache = [];
  var latestStats = null;
  var lastDemoAt = 0;
  var demoSeed = 0;

  var persistentEnabled = true;
  var bordersEnabled = true;
  var lastFeatures = {};
  var persistentArcs = {};
  var lastAllIPs = [];
  var banSet = {};
  var countryGroups = {};
  var countryMetaByCC = null;
  var hoverCC = '';
  var hoverSource = '';
  var hoverIP = '';
  var tipPos = { x: 0, y: 0 };
  var tipPinnedX = null, tipPinnedY = null;
  var hoverHideTimer = 0;
  var tipInside = false;
  var labelPool = [];
  var lastLabelPickAt = 0;
  var activeLabelItems = [];
  var lastServerLatLon = '';
  var lastImpactSpawnAt = 0;
  var impactPool = [];

  var HOTSPOTS = [
    { loc: '美国 · 加州', cc: 'US', lat: 37.42, lon: -122.08 },
    { loc: '美国 · 纽约州', cc: 'US', lat: 40.71, lon: -74.00 },
    { loc: '美国 · 德州', cc: 'US', lat: 32.77, lon: -96.79 },
    { loc: '俄罗斯 · 莫斯科', cc: 'RU', lat: 55.75, lon: 37.61 },
    { loc: '德国 · 黑森州', cc: 'DE', lat: 50.11, lon: 8.68 },
    { loc: '荷兰', cc: 'NL', lat: 52.37, lon: 4.90 },
    { loc: '英国 · 英格兰', cc: 'GB', lat: 51.50, lon: -0.12 },
    { loc: '新加坡', cc: 'SG', lat: 1.35, lon: 103.82 },
    { loc: '日本 · 东京都', cc: 'JP', lat: 35.68, lon: 139.69 },
    { loc: '韩国', cc: 'KR', lat: 37.56, lon: 126.97 },
    { loc: '印度 · 孟买', cc: 'IN', lat: 19.07, lon: 72.87 },
    { loc: '越南 · 河内', cc: 'VN', lat: 21.02, lon: 105.83 },
    { loc: '巴西 · 圣保罗州', cc: 'BR', lat: -23.55, lon: -46.63 },
    { loc: '法国 · 法兰西岛大区', cc: 'FR', lat: 48.85, lon: 2.35 },
    { loc: '澳大利亚 · 新南威尔士州', cc: 'AU', lat: -33.86, lon: 151.20 },
    { loc: '加拿大 · 安大略省', cc: 'CA', lat: 43.65, lon: -79.38 },
    { loc: '乌克兰 · 基辅', cc: 'UA', lat: 50.45, lon: 30.52 },
    { loc: '土耳其 · 伊斯坦布尔', cc: 'TR', lat: 41.00, lon: 28.97 }
  ];
  var DEMO_TYPES = ['SQL 注入攻击', 'XSS 跨站脚本攻击', '远程命令执行攻击（RCE）', '本地文件包含攻击（LFI）', '目录遍历攻击（路径穿越）', '恶意扫描器探测'];

  function escHtml(s) {
    if (s === null || s === undefined) return '';
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function fmtInt(n) { return Number(n || 0).toLocaleString('en-US'); }

  function buildDOM() {
    if (built) return;
    built = true;
    overlay = document.createElement('div');
    overlay.id = 'kwafScreen';
    overlay.innerHTML =
      '<div class="bs-head">' +
        '<div class="bs-brand">' +
          '<div class="bs-logo"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2.5 4 5.6v6c0 5.1 3.4 9.4 8 10.9 4.6-1.5 8-5.8 8-10.9v-6L12 2.5Z"/><path d="m8.3 12.2 2.4 2.4 4.8-4.9"/></svg></div>' +
          '<div><div class="bs-title">KWAF 全球网络安全态势防护大屏</div><div class="bs-sub">REAL-TIME GLOBAL THREAT DEFENSE &amp; SITUATIONAL AWARENESS</div></div>' +
        '</div>' +
        '<div class="bs-head-right">' +
          '<span class="bs-pill"><i class="bs-dot" id="bsEngineDot"></i><span id="bsEngineTxt">引擎正常</span></span>' +
          '<span class="bs-pill" id="bsNodePill">节点 · 中国香港</span>' +
          '<span class="bs-clock" id="bsClock">--:--:--</span>' +
          '<button class="bs-btn" id="bsDemoBtn" title="开启后模拟全球攻击弧线演示效果（不写入真实日志）">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m5 3 14 9-14 9V3z"/></svg>演示弧线</button>' +
          '<button class="bs-btn active" id="bsRotateBtn">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>自转</button>' +
          '<button class="bs-btn active" id="bsPersistBtn" title="持续显示所有攻击 IP 的攻击抛物线">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 17c4-10 14-10 18 0"/><circle cx="3" cy="17" r="1.6"/><circle cx="21" cy="17" r="1.6"/></svg>常驻弧线</button>' +
          '<button class="bs-btn active" id="bsBordersBtn" title="显示/隐藏地球国家边界轮廓线">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 3 3 6v15l6-3 6 3 6-3V3l-6 3-6-3Z"/><path d="M9 3v15M15 6v15"/></svg>国界轮廓</button>' +
          '<button class="bs-btn" id="bsFullBtn">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M8 3H5a2 2 0 0 0-2 2v3m18 0V5a2 2 0 0 0-2-2h-3m0 18h3a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2h3"/></svg>全屏</button>' +
          '<button class="bs-btn danger" id="bsCloseBtn">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6 6 18M6 6l12 12"/></svg>退出大屏</button>' +
        '</div>' +
      '</div>' +
      '<div class="bs-kpis">' +
        '<div class="bs-kpi" style="--kc:#38bdf8"><div class="bs-kpi-top"><span>累计处理请求</span><span class="bs-kpi-sub" id="bsReqRate">0 /s</span></div><div class="bs-kpi-val"><span class="bs-kpi-num" id="bsTotal">0</span><span class="bs-kpi-unit">次</span></div></div>' +
        '<div class="bs-kpi" style="--kc:#f43f5e"><div class="bs-kpi-top"><span>已拦截攻击</span><span class="bs-kpi-sub" id="bsBlockRate">0 /s</span></div><div class="bs-kpi-val"><span class="bs-kpi-num red" id="bsBlocked">0</span><span class="bs-kpi-unit">次</span><span class="bs-kpi-unit" id="bsBlockPct">0%</span></div></div>' +
        '<div class="bs-kpi" style="--kc:#f59e0b"><div class="bs-kpi-top"><span>观察模式命中</span><span class="bs-kpi-sub">观察</span></div><div class="bs-kpi-val"><span class="bs-kpi-num amber" id="bsObs">0</span><span class="bs-kpi-unit">次</span></div></div>' +
        '<div class="bs-kpi" style="--kc:#a855f7"><div class="bs-kpi-top"><span>CC 频率超限 (429)</span><span class="bs-kpi-sub">限流</span></div><div class="bs-kpi-val"><span class="bs-kpi-num" id="bsRate">0</span><span class="bs-kpi-unit">次</span></div></div>' +
        '<div class="bs-kpi" style="--kc:#10b981"><div class="bs-kpi-top"><span>当前封禁 IP</span><span class="bs-kpi-sub">实时</span></div><div class="bs-kpi-val"><span class="bs-kpi-num green" id="bsBans">0</span><span class="bs-kpi-unit">个</span></div></div>' +
        '<div class="bs-kpi" style="--kc:#60a5fa"><div class="bs-kpi-top"><span>受保护站点</span><span class="bs-kpi-sub" id="bsCrsInfo">CRS</span></div><div class="bs-kpi-val"><span class="bs-kpi-num" id="bsSites">0</span><span class="bs-kpi-unit">个站点</span></div></div>' +
      '</div>' +
      '<div class="bs-body">' +
        '<div class="bs-col">' +
          '<div class="bs-panel" style="flex:1.05">' +
            '<div class="bs-panel-h"><span>实时流量与拦截趋势（60 秒）</span><span class="bs-mini">1s 粒度</span></div>' +
            '<canvas id="bsRateCanvas"></canvas>' +
            '<div class="bs-rate-foot"><span><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#38bdf8;margin-right:4px"></i>请求</span><span><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#fb7185;margin-right:4px"></i>拦截/限流</span><span><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#fbbf24;margin-right:4px"></i>观察命中</span></div>' +
          '</div>' +
          '<div class="bs-panel" style="flex:1.25">' +
            '<div class="bs-panel-h"><span>攻击类型 Top 10</span><span class="bs-mini">真实告警规则</span></div>' +
            '<div class="bs-panel-b" id="bsTopTypes"><div class="bs-empty">暂无攻击数据</div></div>' +
          '</div>' +
          '<div class="bs-panel fixed-h">' +
            '<div class="bs-panel-h"><span>增强防护实时控制台</span><span class="bs-mini">热生效</span></div>' +
            '<div class="bs-switch-list">' +
              '<label class="bs-sw-item"><span>智能自动封禁<small>拦截模式下高频攻击 IP 自动封禁</small></span><input type="checkbox" data-feat="auto_ban_enabled" id="bsSwAutoBan"></label>' +
              '<label class="bs-sw-item"><span>仅放行中国大陆 IP<small>GeoIP 地域防护 · 白名单自动豁免</small></span><input type="checkbox" data-feat="china_only" id="bsSwChinaOnly"></label>' +
              '<label class="bs-sw-item"><span>扫描器 UA 拦截<small>sqlmap / nuclei / nikto 等指纹</small></span><input type="checkbox" data-feat="scanner_block" id="bsSwScanner"></label>' +
              '<label class="bs-sw-item"><span>空 UA 请求拦截<small>拦截无 User-Agent 裸脚本请求</small></span><input type="checkbox" data-feat="block_empty_ua" id="bsSwEmptyUA"></label>' +
            '</div>' +
          '</div>' +
        '</div>' +
        '<div class="bs-center">' +
          '<div class="bs-br-tr"></div><div class="bs-br-tl"></div>' +
          '<div class="bs-globe-top"><span>3D 全球攻击链路实时监测</span><span id="bsActiveArcs">活跃链路 0</span></div>' +
          '<div class="bs-country-search">' +
            '<input type="text" id="bsCountrySearch" list="bsCountryDatalist" placeholder="搜索国家定位（如 美国 / US）" autocomplete="off">' +
            '<button type="button" id="bsCountrySearchBtn" title="定位并查看该国攻击 IP">定位</button>' +
            '<datalist id="bsCountryDatalist"></datalist>' +
          '</div>' +
          '<div id="bsGlobeCanvasHost"></div>' +
          '<div id="bsLabels"><div class="bs-srv-label" id="bsSrvLabel">防护中心 · 中国香港</div></div>' +
          '<div class="bs-globe-bottom">' +
            '<div class="bs-legend"><span><i style="background:#ff3b5c"></i>已拦截/封禁</span><span><i style="background:#ffb020"></i>观察/记录</span><span><i style="background:#c084fc"></i>CC 限流</span></div>' +
            '<div class="bs-country-chips" id="bsCountryChips"></div>' +
            '<div class="bs-globe-hint">拖拽旋转 · 滚轮缩放 · 悬停国家查看全部攻击 IP</div>' +
          '</div>' +
        '</div>' +
        '<div class="bs-col">' +
          '<div class="bs-panel" style="flex:1.1">' +
            '<div class="bs-panel-h"><span>攻击来源国家 / 地区 Top 10</span><span class="bs-mini" id="bsGeoSrc">离线 GeoIP</span></div>' +
            '<div class="bs-panel-b" id="bsTopRegions"><div class="bs-empty">暂无地区数据</div></div>' +
          '</div>' +
          '<div class="bs-panel" style="flex:1.05">' +
            '<div class="bs-panel-h"><span>攻击来源 IP Top 10</span><span class="bs-mini">含地理归属</span></div>' +
            '<div class="bs-panel-b" id="bsTopIPs"><div class="bs-empty">暂无 IP 数据</div></div>' +
          '</div>' +
          '<div class="bs-panel" style="flex:1.55">' +
            '<div class="bs-panel-h"><span>实时攻击动态流</span><span class="bs-mini">2 秒刷新</span></div>' +
            '<div class="bs-panel-b" id="bsLiveFeed"><div class="bs-empty">正在监听攻击流量...</div></div>' +
          '</div>' +
        '</div>' +
      '</div>' +
      '<div class="bs-ticker">' +
        '<div class="bs-ticker-tag">实时播报</div>' +
        '<div class="bs-ticker-view"><div class="bs-ticker-inner" id="bsTicker"></div></div>' +
      '</div>' +
      '<div id="bsCountryTip" class="bs-country-tip"></div>';

    document.body.appendChild(overlay);
    var tipEl = document.getElementById('bsCountryTip');
    tipEl.addEventListener('mouseenter', function () {
      tipInside = true;
      if (hoverHideTimer) { clearTimeout(hoverHideTimer); hoverHideTimer = 0; }
    });
    tipEl.addEventListener('mouseleave', function () {
      tipInside = false;
      scheduleHideCountry(200);
    });

    document.getElementById('bsCloseBtn').onclick = function () { closeBigScreen(); };
    document.getElementById('bsFullBtn').onclick = function () {
      try {
        if (!document.fullscreenElement) {
          if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen();
        } else {
          document.exitFullscreen();
        }
      } catch (e) {}
    };
    var demoBtn = document.getElementById('bsDemoBtn');
    demoBtn.onclick = function () {
      demoMode = !demoMode;
      demoBtn.classList.toggle('active', demoMode);
      if (demoMode) fireDemoBurst(6);
    };
    var rotBtn = document.getElementById('bsRotateBtn');
    rotBtn.onclick = function () {
      autoRotate = !autoRotate;
      rotBtn.classList.toggle('active', autoRotate);
    };
    var persistBtn = document.getElementById('bsPersistBtn');
    persistBtn.onclick = function () {
      persistentEnabled = !persistentEnabled;
      persistBtn.classList.toggle('active', persistentEnabled);
      if (persistentEnabled) {
        syncPersistentArcs(lastAllIPs);
      } else {
        clearAllPersistentArcs();
      }
    };
    var bordersBtn = document.getElementById('bsBordersBtn');
    bordersBtn.onclick = function () {
      bordersEnabled = !bordersEnabled;
      bordersBtn.classList.toggle('active', bordersEnabled);
      if (three && three.countryBorders) three.countryBorders.visible = bordersEnabled;
    };
    var dl = document.getElementById('bsCountryDatalist');
    if (dl && window.KWAF_COUNTRIES) {
      var opts = '';
      window.KWAF_COUNTRIES.forEach(function (c) {
        var zh = c.zh || c.name || c.cc;
        opts += '<option value="' + escHtml(zh) + '">' + escHtml(c.cc) + ' · ' + escHtml(zh) + '</option>';
      });
      dl.innerHTML = opts;
    }
    function jumpToSearchedCountry() {
      var inp = document.getElementById('bsCountrySearch');
      var q = inp ? inp.value.trim() : '';
      if (!q) return;
      var meta = findCountryMetaByQuery(q);
      if (!meta) {
        if (typeof toast === 'function') toast('未找到匹配的国家或地区：' + q, 'warn');
        return;
      }
      focusCountry(meta.cc);
      setHoverCountry(meta.cc, 'panel');
      var host = document.getElementById('bsGlobeCanvasHost');
      var hr = host ? host.getBoundingClientRect() : { left: 500, top: 100, width: 600 };
      showCountryTooltip(meta.cc, hr.left + hr.width * 0.62, hr.top + 92, false);
      if (inp) inp.blur();
    }
    var searchBtn = document.getElementById('bsCountrySearchBtn');
    if (searchBtn) searchBtn.onclick = jumpToSearchedCountry;
    var searchInp = document.getElementById('bsCountrySearch');
    if (searchInp) {
      searchInp.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') { e.preventDefault(); jumpToSearchedCountry(); }
        e.stopPropagation();
      });
      searchInp.addEventListener('change', jumpToSearchedCountry);
    }

    function bindPanelHover(containerId, rowSelector) {
      var box = document.getElementById(containerId);
      if (!box) return;
      box.addEventListener('mouseover', function (e) {
        var row = e.target && e.target.closest ? e.target.closest(rowSelector) : null;
        if (!row || !row.getAttribute('data-cc')) return;
        var cc = row.getAttribute('data-cc');
        var r = row.getBoundingClientRect();
        tipPinnedX = r.left - 12;
        tipPinnedY = r.top;
        showCountryTooltip(cc, tipPinnedX, tipPinnedY, true);
        setHoverCountry(cc, 'panel');
      });
      box.addEventListener('mouseout', function (e) {
        var row = e.target && e.target.closest ? e.target.closest(rowSelector) : null;
        if (!row) return;
        var to = e.relatedTarget;
        if (to && row.contains(to)) return;
        if (to && tipEl.contains(to)) return;
        scheduleHideCountry(240);
      });
      box.addEventListener('click', function (e) {
        var row = e.target && e.target.closest ? e.target.closest(rowSelector) : null;
        if (!row || !row.getAttribute('data-cc')) return;
        if (e.target && e.target.closest('[data-bs-ban]')) return;
        focusCountry(row.getAttribute('data-cc'));
      });
    }
    bindPanelHover('bsTopRegions', '.bs-geo-row');
    bindPanelHover('bsCountryChips', '.bs-chip');

    var topIPsBox = document.getElementById('bsTopIPs');
    if (topIPsBox) {
      topIPsBox.addEventListener('mouseover', function (e) {
        var row = e.target && e.target.closest ? e.target.closest('.bs-ip-row[data-ip]') : null;
        hoverIP = row ? row.getAttribute('data-ip') || '' : '';
      });
      topIPsBox.addEventListener('mouseleave', function () { hoverIP = ''; });
    }
    overlay.addEventListener('click', function (e) {
      var closeTip = e.target && e.target.closest ? e.target.closest('[data-tip-close]') : null;
      if (closeTip) {
        setHoverCountry('', '');
        hideCountryTooltip();
        return;
      }
      var bcBtn = e.target && e.target.closest ? e.target.closest('[data-ban-country]') : null;
      if (bcBtn) {
        banCountryIPs(bcBtn.getAttribute('data-ban-country'));
        return;
      }
      var gcBtn = e.target && e.target.closest ? e.target.closest('[data-geo-cc]') : null;
      if (gcBtn) {
        toggleCountryGeoBlock(gcBtn.getAttribute('data-geo-cc'));
        return;
      }
      var b = e.target && e.target.closest ? e.target.closest('[data-bs-ban]') : null;
      if (b) {
        var ip = b.getAttribute('data-bs-ban');
        if (typeof window.quickBan === 'function') {
          window.quickBan(ip);
          var tipEl2 = document.getElementById('bsCountryTip');
          if (tipEl2 && tipEl2.style.display !== 'none') {
            var curCC = tipEl2.getAttribute('data-cc');
            setTimeout(function () { if (curCC && hoverCC === curCC) tipEl2._dirty = true; }, 900);
          }
          setTimeout(function () {
            pollOnce();
            var t3 = document.getElementById('bsCountryTip');
            if (t3 && t3.style.display !== 'none' && t3.getAttribute('data-cc')) {
              t3._dirty = true;
              showCountryTooltip(t3.getAttribute('data-cc'), tipPos.x, tipPos.y, !!tipPinnedX);
            }
          }, 1300);
        }
      }
    });
    overlay.querySelectorAll('input[data-feat]').forEach(function (inp) {
      inp.addEventListener('change', function () {
        var key = inp.getAttribute('data-feat');
        var val = inp.checked;
        if (key === 'china_only' && val && !confirm('开启「仅放行中国大陆 IP」后，受保护站点（拦截模式下）将拒绝中国大陆以外的来源访问，白名单 IP 不受影响。\n\n确认开启？')) {
          inp.checked = false;
          return;
        }
        inp.disabled = true;
        var patch = {};
        patch[key] = val;
        api('save_screen_features', { payload: JSON.stringify(patch) }, 60000).then(function (r) {
          inp.disabled = false;
          if (typeof toast === 'function') toast(r.msg || (r.status ? '已生效' : '保存失败'), r.status ? 'ok' : 'err');
          setTimeout(pollOnce, 800);
        });
      });
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && isOpen) {
        if (document.fullscreenElement) return;
        closeBigScreen();
      }
    });
  }

  function updateClock() {
    var el = document.getElementById('bsClock');
    if (el) {
      var d = new Date();
      function p(n) { return n < 10 ? '0' + n : '' + n; }
      el.textContent = p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()) + '  ' + (d.getMonth() + 1) + '/' + d.getDate();
    }
  }


  function latLonToVec3(lat, lon, radius) {
    var phi = (90 - lat) * Math.PI / 180;
    var theta = (lon + 180) * Math.PI / 180;
    return new THREE.Vector3(
      -radius * Math.sin(phi) * Math.cos(theta),
      radius * Math.cos(phi),
      radius * Math.sin(phi) * Math.sin(theta)
    );
  }

  function makeGlowTexture(inner, outer) {
    var c = document.createElement('canvas');
    c.width = 64; c.height = 64;
    var ctx = c.getContext('2d');
    var g = ctx.createRadialGradient(32, 32, 0, 32, 32, 32);
    g.addColorStop(0, inner || 'rgba(255,255,255,1)');
    g.addColorStop(0.28, outer || 'rgba(255,255,255,0.6)');
    g.addColorStop(1, 'rgba(255,255,255,0)');
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, 64, 64);
    var t = new THREE.CanvasTexture(c);
    return t;
  }

  function makeGlowSprite(tex, colorHex, scale) {
    var mat = new THREE.SpriteMaterial({ map: tex, color: colorHex, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false });
    var sp = new THREE.Sprite(mat);
    sp.scale.set(scale, scale, 1);
    return sp;
  }

  function initGlobe() {
    if (globeReady) { resizeGlobe(); return; }
    if (typeof THREE === 'undefined') {
      globeInitTries++;
      if (globeInitTries < 15 && isOpen) setTimeout(initGlobe, 600);
      else document.getElementById('bsGlobeCanvasHost').innerHTML = '<div style="padding-top:180px;text-align:center;color:#64748b">3D 组件加载失败，请刷新页面重试</div>';
      return;
    }
    var host = document.getElementById('bsGlobeCanvasHost');
    host.innerHTML = '';
    var w = host.clientWidth || 800, h = host.clientHeight || 560;

    var renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(w, h);
    renderer.setClearColor(0x000000, 0);
    host.appendChild(renderer.domElement);

    var scene = new THREE.Scene();
    var camera = new THREE.PerspectiveCamera(40, w / h, 0.1, 120);
    camera.position.set(0, 0, cameraZ);
    camera.lookAt(0, 0, 0);

    scene.add(new THREE.AmbientLight(0x88bbff, 0.85));
    var dir = new THREE.DirectionalLight(0xffffff, 1.2);
    dir.position.set(4, 3, 6);
    scene.add(dir);

    var tiltGroup = new THREE.Group();
    tiltGroup.rotation.x = rotX;
    scene.add(tiltGroup);
    var earthGroup = new THREE.Group();
    tiltGroup.add(earthGroup);

    var ocean = new THREE.Mesh(
      new THREE.SphereGeometry(0.996, 64, 64),
      new THREE.MeshPhongMaterial({ color: 0x0a2349, emissive: 0x05142e, specular: 0x2563eb, shininess: 36 })
    );
    earthGroup.add(ocean);

    var gratMat = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.11 });
    for (var lat = -60; lat <= 60; lat += 30) {
      var pts = [];
      for (var lon = -180; lon <= 180; lon += 4) pts.push(latLonToVec3(lat, lon, 0.998));
      var geo = new THREE.BufferGeometry().setFromPoints(pts);
      earthGroup.add(new THREE.Line(geo, gratMat));
    }
    for (var lon0 = -180; lon0 < 180; lon0 += 30) {
      var pts2 = [];
      for (var lat0 = -90; lat0 <= 90; lat0 += 4) pts2.push(latLonToVec3(lat0, lon0, 0.998));
      earthGroup.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts2), gratMat));
    }

    var linePos = [];
    var earthLines = window.KWAF_EARTH_LINES || [];
    for (var li = 0; li < earthLines.length; li++) {
      var seg = earthLines[li];
      for (var k = 0; k + 3 < seg.length; k += 4) {
        var v1 = latLonToVec3(seg[k + 1], seg[k], 1.001);
        var v2 = latLonToVec3(seg[k + 3], seg[k + 2], 1.001);
        linePos.push(v1.x, v1.y, v1.z, v2.x, v2.y, v2.z);
      }
    }
    var lineGeo = new THREE.BufferGeometry();
    lineGeo.setAttribute('position', new THREE.Float32BufferAttribute(linePos, 3));
    earthGroup.add(new THREE.LineSegments(lineGeo, new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.5 })));

    var dotPos = [];
    var earthDots = window.KWAF_EARTH_DOTS || [];
    for (var di = 0; di < earthDots.length; di++) {
      var dv = latLonToVec3(earthDots[di][1], earthDots[di][0], 1.003);
      dotPos.push(dv.x, dv.y, dv.z);
    }
    var dotGeo = new THREE.BufferGeometry();
    dotGeo.setAttribute('position', new THREE.Float32BufferAttribute(dotPos, 3));
    var dotTex = makeGlowTexture('rgba(255,255,255,1)', 'rgba(125,211,252,0.7)');
    var dots = new THREE.Points(dotGeo, new THREE.PointsMaterial({
      size: 0.019, map: dotTex, color: 0x38bdf8, transparent: true, opacity: 0.8,
      blending: THREE.AdditiveBlending, depthWrite: false, sizeAttenuation: true
    }));
    earthGroup.add(dots);

    var countryBorders = buildCountryBordersMesh();
    countryBorders.visible = bordersEnabled;
    earthGroup.add(countryBorders);

    var atmMat = new THREE.ShaderMaterial({
      uniforms: { c: { value: 0.62 }, p: { value: 4.2 }, glowColor: { value: new THREE.Color(0x1d8cf8) } },
      vertexShader: [
        'varying vec3 vNormal;',
        'void main(){ vNormal = normalize(normalMatrix * normal); gl_Position = projectionMatrix * modelViewMatrix * vec4(position,1.0); }'
      ].join('\n'),
      fragmentShader: [
        'uniform float c; uniform float p; uniform vec3 glowColor; varying vec3 vNormal;',
        'void main(){ float intensity = pow(c - dot(vNormal, vec3(0.0,0.0,1.0)), p); gl_FragColor = vec4(glowColor, 1.0) * intensity; }'
      ].join('\n'),
      blending: THREE.AdditiveBlending, side: THREE.BackSide, transparent: true, depthWrite: false
    });
    scene.add(new THREE.Mesh(new THREE.SphereGeometry(1.14, 64, 64), atmMat));

    var haloTex = makeGlowTexture('rgba(56,189,248,0.16)', 'rgba(37,99,235,0.08)');
    var halo = new THREE.Sprite(new THREE.SpriteMaterial({ map: haloTex, color: 0x38bdf8, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false }));
    halo.scale.set(3.4, 3.4, 1);
    scene.add(halo);

    var starPos = [];
    for (var si = 0; si < 1100; si++) {
      var r = 22 + Math.random() * 28;
      var th = Math.random() * Math.PI * 2;
      var ph = Math.acos(2 * Math.random() - 1);
      starPos.push(r * Math.sin(ph) * Math.cos(th), r * Math.cos(ph), r * Math.sin(ph) * Math.sin(th));
    }
    var starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.Float32BufferAttribute(starPos, 3));
    scene.add(new THREE.Points(starGeo, new THREE.PointsMaterial({ size: 0.09, color: 0x7dd3fc, transparent: true, opacity: 0.55, depthWrite: false })));

    var serverLocal = latLonToVec3(serverLL.lat, serverLL.lon, 1.006).normalize();
    var serverMarkGroup = new THREE.Group();
    earthGroup.add(serverMarkGroup);
    var sv = serverLocal.clone().multiplyScalar(1.012);
    var srvCore = new THREE.Mesh(new THREE.SphereGeometry(0.013, 16, 16), new THREE.MeshBasicMaterial({ color: 0xfde047 }));
    srvCore.position.copy(sv);
    serverMarkGroup.add(srvCore);
    var glowTex = makeGlowTexture();
    var srvGlow = makeGlowSprite(glowTex, 0xfbbf24, 0.16);
    srvGlow.position.copy(sv.clone().multiplyScalar(1.012));
    serverMarkGroup.add(srvGlow);
    var beamLen = 0.2;
    var beamGeo = new THREE.CylinderGeometry(0.002, 0.011, beamLen, 12, 1, true);
    beamGeo.translate(0, beamLen / 2, 0);
    var beamMat = new THREE.MeshBasicMaterial({ color: 0xfbbf24, transparent: true, opacity: 0.55, blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide });
    var beam = new THREE.Mesh(beamGeo, beamMat);
    beam.position.copy(sv);
    beam.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), serverLocal.clone().normalize());
    serverMarkGroup.add(beam);
    var ripples = [];
    var ringGeo = new THREE.RingGeometry(0.78, 1.0, 48);
    for (var ri = 0; ri < 3; ri++) {
      var rMat = new THREE.MeshBasicMaterial({ color: 0xfbbf24, transparent: true, opacity: 0.7, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false });
      var ring = new THREE.Mesh(ringGeo, rMat);
      ring.position.copy(serverLocal.clone().multiplyScalar(1.008));
      ring.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), serverLocal.clone().normalize());
      earthGroup.add(ring);
      ripples.push({ mesh: ring, phase: ri / 3 });
    }

    var svUnit = serverLocal.clone().normalize();
    var vTilt = svUnit.clone().applyAxisAngle(new THREE.Vector3(1, 0, 0), rotX);
    rotY = Math.atan2(-vTilt.x, vTilt.z);
    targetRotY = rotY;
    earthGroup.rotation.y = rotY;

    three = {
      scene: scene, camera: camera, renderer: renderer, host: host,
      earthGroup: earthGroup, tiltGroup: tiltGroup, serverLocal: serverLocal,
      ocean: ocean, raycaster: new THREE.Raycaster(),
      countryBorders: countryBorders,
      countryHighlight: new THREE.Group(),
      ripples: ripples, arcs: [], labels: [], glowTex: glowTex,
      spriteMats: {
        red: makeSharedSpriteMat(0xff3b5c, glowTex), amber: makeSharedSpriteMat(0xffb020, glowTex),
        purple: makeSharedSpriteMat(0xc084fc, glowTex), cyan: makeSharedSpriteMat(0x38bdf8, glowTex), gold: makeSharedSpriteMat(0xfbbf24, glowTex)
      }
    };
    earthGroup.add(three.countryHighlight);
    impactPool = [];
    for (var pi = 0; pi < 14; pi++) {
      var pMat = new THREE.MeshBasicMaterial({ color: 0xff5c7a, transparent: true, opacity: 0, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false });
      var pRing = new THREE.Mesh(ringGeo, pMat);
      pRing.position.copy(serverLocal.clone().multiplyScalar(1.012));
      pRing.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), serverLocal.clone().normalize());
      pRing.visible = false;
      earthGroup.add(pRing);
      impactPool.push({ mesh: pRing, active: false, start: 0 });
    }
    globeReady = true;

    var downX = 0, downY = 0, movedDist = 0, lastHoverCheck = 0;
    host.onpointerdown = function (e) {
      dragging = true; lastPX = e.clientX; lastPY = e.clientY;
      downX = e.clientX; downY = e.clientY; movedDist = 0;
      if (hoverHideTimer) { clearTimeout(hoverHideTimer); hoverHideTimer = 0; }
      try { host.setPointerCapture(e.pointerId); } catch (err) {}
    };
    host.onpointermove = function (e) {
      if (dragging) {
        var dx = e.clientX - lastPX, dy = e.clientY - lastPY;
        movedDist = Math.max(movedDist, Math.hypot(e.clientX - downX, e.clientY - downY));
        lastPX = e.clientX; lastPY = e.clientY;
        rotY += dx * 0.0055;
        rotX = Math.max(-0.85, Math.min(0.95, rotX + dy * 0.0045));
        targetRotY = null;
        host.style.cursor = 'grabbing';
        return;
      }
      var nowMs = performance.now();
      if (nowMs - lastHoverCheck < 45) return;
      lastHoverCheck = nowMs;
      handleGlobeHover(e.clientX, e.clientY);
    };
    host.onpointerup = function (e) {
      var wasDrag = movedDist > 6;
      dragging = false;
      try { host.releasePointerCapture(e.pointerId); } catch (err) {}
      host.style.cursor = hoverCC ? 'pointer' : 'grab';
      if (!wasDrag) {
        var cc = pickCountryAtScreen(e.clientX, e.clientY);
        if (cc) {
          focusCountry(cc, true);
        }
      }
    };
    host.onpointercancel = function () { dragging = false; };
    host.onpointerleave = function () {
      if (!tipInside) scheduleHideCountry(320);
    };
    host.onwheel = function (e) {
      e.preventDefault();
      cameraZ = Math.max(1.65, Math.min(5.2, cameraZ + e.deltaY * 0.0018));
    };
    if (typeof ResizeObserver !== 'undefined') {
      var ro = new ResizeObserver(function () { resizeGlobe(); });
      ro.observe(host);
    }
  }

  function makeSharedSpriteMat(colorHex, tex) {
    return new THREE.SpriteMaterial({ map: tex, color: colorHex, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false });
  }

  function resizeGlobe() {
    if (!globeReady || !three) return;
    var w = three.host.clientWidth, h = three.host.clientHeight;
    if (!w || !h) return;
    three.camera.aspect = w / h;
    three.camera.updateProjectionMatrix();
    three.renderer.setSize(w, h);
  }

  function slerpDir(a, b, t) {
    var dot = Math.max(-1, Math.min(1, a.dot(b)));
    var omega = Math.acos(dot);
    if (omega < 1e-4) return a.clone();
    var so = Math.sin(omega);
    return a.clone().multiplyScalar(Math.sin((1 - t) * omega) / so).add(b.clone().multiplyScalar(Math.sin(t * omega) / so));
  }

  function actionStyle(ev) {
    if (ev.category === 'cc' || ev.action === '429') return { key: 'purple', color: 0xc084fc, css: '#c084fc', tag: '限流', cls: 'purple' };
    if (ev.action === '403' || ev.action === 'ban') {
      if (ev.category === 'autoban') return { key: 'red', color: 0xff3b5c, css: '#ff3b5c', tag: '自动封禁', cls: '' };
      return { key: 'red', color: 0xff3b5c, css: '#ff3b5c', tag: '已拦截', cls: '' };
    }
    return { key: 'amber', color: 0xffb020, css: '#ffb020', tag: '观察', cls: 'amber' };
  }

  function spawnArc(lat, lon, opt) {
    if (!globeReady || !three) return;
    lat = Number(lat); lon = Number(lon);
    if (!isFinite(lat) || !isFinite(lon) || (lat === 0 && lon === 0)) return;
    if (Math.abs(lat - serverLL.lat) < 0.8 && Math.abs(lon - serverLL.lon) < 0.8) return;

    var arcs = three.arcs;
    if (arcs.length >= 34) {
      var old = arcs.shift();
      disposeArc(old);
    }

    var startUnit = latLonToVec3(lat, lon, 1).normalize();
    var endUnit = three.serverLocal.clone().normalize();
    var dot = Math.max(-1, Math.min(1, startUnit.dot(endUnit)));
    var omega = Math.acos(dot);
    var H = 0.11 + 0.5 * (omega / Math.PI);
    var pts = [];
    for (var i = 0; i <= 64; i++) {
      var t = i / 64;
      var p = slerpDir(startUnit, endUnit, t).multiplyScalar(1.006 + H * 4 * t * (1 - t));
      pts.push(p);
    }
    var curve = new THREE.CatmullRomCurve3(pts);
    var colorHex = opt.color || 0xff3b5c;

    var baseGeo = new THREE.TubeGeometry(curve, 72, 0.0028, 6, false);
    var baseMat = new THREE.MeshBasicMaterial({ color: colorHex, transparent: true, opacity: 0.28, blending: THREE.AdditiveBlending, depthWrite: false });
    var baseMesh = new THREE.Mesh(baseGeo, baseMat);
    three.earthGroup.add(baseMesh);

    var trailGeo = new THREE.TubeGeometry(curve, 72, 0.0042, 6, false);
    var trailIdxCount = trailGeo.index.count;
    trailGeo.setDrawRange(0, 0);
    var trailMat = new THREE.MeshBasicMaterial({ color: colorHex, transparent: true, opacity: 0.95, blending: THREE.AdditiveBlending, depthWrite: false });
    var trailMesh = new THREE.Mesh(trailGeo, trailMat);
    three.earthGroup.add(trailMesh);

    var head = new THREE.Sprite(three.spriteMats[opt.spriteKey || 'red']);
    head.scale.set(0.055, 0.055, 1);
    head.position.copy(curve.getPointAt(0));
    three.earthGroup.add(head);

    var srcGlow = new THREE.Sprite(three.spriteMats[opt.spriteKey || 'red']);
    srcGlow.scale.set(0.07, 0.07, 1);
    srcGlow.position.copy(startUnit.clone().multiplyScalar(1.012));
    three.earthGroup.add(srcGlow);

    var impactRing = new THREE.Mesh(
      new THREE.RingGeometry(0.7, 1.0, 40),
      new THREE.MeshBasicMaterial({ color: colorHex, transparent: true, opacity: 0, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false })
    );
    impactRing.position.copy(endUnit.clone().multiplyScalar(1.01));
    impactRing.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), endUnit);
    three.earthGroup.add(impactRing);

    var arc = {
      curve: curve, baseGeo: baseGeo, baseMat: baseMat, baseMesh: baseMesh,
      trailGeo: trailGeo, trailMat: trailMat, trailMesh: trailMesh, trailIdxCount: trailIdxCount,
      head: head, srcGlow: srcGlow, impactRing: impactRing,
      born: performance.now(), flyDur: opt.dur || 2300, fadeDur: 1700, impacted: false
    };
    arcs.push(arc);

    if (opt.label && three.labels.length < 12) {
      var lblBox = document.getElementById('bsLabels');
      var el = document.createElement('div');
      el.className = 'bs-arc-label';
      el.style.color = opt.css || '#fecdd3';
      el.innerHTML = escHtml(opt.label) + (opt.sub ? '<small>' + escHtml(opt.sub) + '</small>' : '');
      lblBox.appendChild(el);
      three.labels.push({ el: el, localPos: startUnit.clone().multiplyScalar(1.05 + H * 0.35), born: performance.now(), life: 4600 });
    }
  }

  function disposeArc(a) {
    if (!three) return;
    three.earthGroup.remove(a.baseMesh);
    three.earthGroup.remove(a.trailMesh);
    three.earthGroup.remove(a.head);
    three.earthGroup.remove(a.srcGlow);
    three.earthGroup.remove(a.impactRing);
    a.baseGeo.dispose(); a.baseMat.dispose();
    a.trailGeo.dispose(); a.trailMat.dispose();
    a.impactRing.geometry.dispose(); a.impactRing.material.dispose();
  }

  function animate(now) {
    if (!isOpen) { rafId = 0; return; }
    rafId = requestAnimationFrame(animate);
    if (!globeReady || !three) return;

    if (autoRotate && !dragging && targetRotY === null && !hoverCC) rotY += 0.0016;
    if (targetRotY !== null) {
      rotY += (targetRotY - rotY) * 0.06;
      if (Math.abs(targetRotY - rotY) < 0.002) targetRotY = null;
    }
    three.earthGroup.rotation.y = rotY;
    three.tiltGroup.rotation.x += (rotX - three.tiltGroup.rotation.x) * 0.12;
    three.camera.position.z += (cameraZ - three.camera.position.z) * 0.15;

    for (var i = 0; i < three.ripples.length; i++) {
      var rp = three.ripples[i];
      var ph = ((now / 2400) + rp.phase) % 1;
      var sc = 0.02 + ph * 0.11;
      rp.mesh.scale.set(sc, sc, 1);
      rp.mesh.material.opacity = (1 - ph) * 0.75;
    }

    if (demoMode && now - lastDemoAt > 950) {
      lastDemoAt = now;
      fireDemoOne();
    }

    var alive = [];
    for (var j = 0; j < three.arcs.length; j++) {
      var a = three.arcs[j];
      var age = now - a.born;
      var t = age / a.flyDur;
      if (t < 1) {
        var headT = Math.max(0.001, t);
        var tailT = Math.max(0, headT - 0.42);
        a.trailGeo.setDrawRange(Math.floor(tailT * a.trailIdxCount / 6) * 6, Math.ceil((headT - tailT) * a.trailIdxCount / 6) * 6);
        a.head.position.copy(a.curve.getPointAt(headT));
        a.head.visible = true;
      } else {
        a.head.visible = false;
        var ft = Math.min(1, (age - a.flyDur) / a.fadeDur);
        a.trailMat.opacity = 0.95 * (1 - ft);
        a.trailGeo.setDrawRange(Math.floor(0.58 * a.trailIdxCount / 6) * 6, Math.ceil((0.42 * (1 - ft)) * a.trailIdxCount / 6) * 6);
        a.baseMat.opacity = 0.28 * (1 - ft);
        a.srcGlow.material.opacity = 0.7 * (1 - ft);
        if (!a.impacted) {
          a.impacted = true;
          a.impactStart = now;
        }
      }
      if (a.impacted) {
        var it = Math.min(1, (now - a.impactStart) / 1100);
        var rs = 0.015 + it * 0.13;
        a.impactRing.scale.set(rs, rs, 1);
        a.impactRing.material.opacity = (1 - it) * 0.9;
      } else {
        a.srcGlow.scale.set(0.07 + Math.sin(age * 0.012) * 0.02, 0.07 + Math.sin(age * 0.012) * 0.02, 1);
      }
      if (age > a.flyDur + a.fadeDur) disposeArc(a);
      else alive.push(a);
    }
    three.arcs = alive;

    updatePersistentArcs(now);

    for (var ii = 0; ii < impactPool.length; ii++) {
      var im = impactPool[ii];
      if (!im.active) continue;
      var itp = (now - im.start) / 900;
      if (itp >= 1) { im.active = false; im.mesh.visible = false; continue; }
      var irs = 0.018 + itp * 0.12;
      im.mesh.scale.set(irs, irs, 1);
      im.mesh.material.opacity = (1 - itp) * 0.85;
    }

    var cntEl = document.getElementById('bsActiveArcs');
    if (cntEl) cntEl.textContent = '常驻链路 ' + Object.keys(persistentArcs).length + ' · 动态 ' + alive.length;

    updateLabels(now);
    updatePersistentLabels(now);
    three.renderer.render(three.scene, three.camera);
  }

  function projectLocal(localPos, camDirVec) {
    var world = three.earthGroup.localToWorld(localPos.clone());
    var toCam = three.camera.position.clone().sub(world).normalize();
    var normal = world.clone().sub(three.tiltGroup.position).normalize();
    var facing = normal.dot(toCam);
    var ndc = world.clone().project(three.camera);
    var w = three.host.clientWidth, h = three.host.clientHeight;
    return { x: (ndc.x * 0.5 + 0.5) * w, y: (-ndc.y * 0.5 + 0.5) * h, facing: facing };
  }

  function updateLabels(now) {
    var box = document.getElementById('bsLabels');
    if (!box) return;
    var srv = document.getElementById('bsSrvLabel');
    if (srv) {
      var sp = projectLocal(three.serverLocal.clone().multiplyScalar(1.08));
      if (sp.facing > 0.05) {
        srv.style.left = sp.x + 'px'; srv.style.top = sp.y + 'px';
        srv.style.opacity = '1';
      } else {
        srv.style.opacity = '0';
      }
    }
    var keep = [];
    for (var i = 0; i < three.labels.length; i++) {
      var l = three.labels[i];
      var age = now - l.born;
      if (age > l.life) { l.el.remove(); continue; }
      var p = projectLocal(l.localPos);
      if (p.facing > 0.08) {
        l.el.style.left = p.x + 'px'; l.el.style.top = p.y + 'px';
        l.el.style.opacity = String(Math.min(1, (l.life - age) / 1200));
      } else {
        l.el.style.opacity = '0';
      }
      keep.push(l);
    }
    three.labels = keep;
  }


  function buildCountryBordersMesh() {
    var pos = [];
    var list = window.KWAF_COUNTRIES || [];
    var maxStepRad = 2.0 * Math.PI / 180;
    for (var i = 0; i < list.length; i++) {
      var c = list[i];
      if (!c.r) continue;
      for (var k = 0; k < c.r.length; k++) {
        var ring = c.r[k];
        if (!ring || ring.length < 2) continue;
        for (var j = 0; j < ring.length; j++) {
          var p0 = ring[j], p1 = ring[(j + 1) % ring.length];
          if (!p0 || !p1 || (j + 1 === ring.length && p0[0] === p1[0] && p0[1] === p1[1])) continue;
          var v0 = latLonToVec3(p0[1], p0[0], 1).normalize();
          var v1 = latLonToVec3(p1[1], p1[0], 1).normalize();
          var omega = Math.acos(Math.max(-1, Math.min(1, v0.dot(v1))));
          if (omega < 1e-5) continue;
          var steps = Math.max(1, Math.ceil(omega / maxStepRad));
          var prev = v0.clone().multiplyScalar(1.0055);
          for (var s = 1; s <= steps; s++) {
            var cur = (s === steps) ? v1.clone().multiplyScalar(1.0055) : slerpDir(v0, v1, s / steps).multiplyScalar(1.0055);
            pos.push(prev.x, prev.y, prev.z, cur.x, cur.y, cur.z);
            prev = cur;
          }
        }
      }
    }
    var geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3));
    var mat = new THREE.LineBasicMaterial({ color: 0x93e2ff, transparent: true, opacity: 0.88, depthWrite: false });
    return new THREE.LineSegments(geo, mat);
  }

  function findCountryMetaByQuery(q) {
    var map = getCountryMetaMap();
    var qu = q.toUpperCase();
    if (qu.length === 2 && map[qu]) return map[qu];
    var list = window.KWAF_COUNTRIES || [];
    var i;
    for (i = 0; i < list.length; i++) {
      if (list[i].zh === q || list[i].name === q) return list[i];
    }
    var ql = q.toLowerCase();
    for (i = 0; i < list.length; i++) {
      if ((list[i].zh && list[i].zh.indexOf(q) >= 0) || (list[i].name && list[i].name.toLowerCase().indexOf(ql) >= 0)) return list[i];
    }
    return null;
  }

  function banCountryIPs(cc) {
    var g = countryGroups[cc];
    if (!g || !g.ips || !g.ips.length) return;
    var targets = g.ips.filter(function (it) { return !it.banned && !banSet[it.ip]; }).map(function (it) { return it.ip; });
    if (!targets.length) {
      if (typeof toast === 'function') toast('该国攻击 IP 均已处于封禁状态', 'ok');
      return;
    }
    if (!confirm('将「' + g.name + '」当前未封禁的 ' + targets.length + ' 个攻击 IP 批量封禁 1 小时？\n\n白名单 IP 会自动豁免。')) return;
    api('batch_ban', { ips: targets.join(','), seconds: 3600, reason: '大屏批量封禁 ' + g.name + ' 攻击源' }, 60000).then(function (r) {
      if (typeof toast === 'function') toast(r.msg || (r.status ? '批量封禁完成' : '批量封禁失败'), r.status ? 'ok' : 'err');
      pollOnce();
      var tipEl = document.getElementById('bsCountryTip');
      if (tipEl && tipEl.getAttribute('data-cc')) {
        setTimeout(function () {
          tipEl._dirty = true;
          showCountryTooltip(tipEl.getAttribute('data-cc'), tipPos.x, tipPos.y, lastTipFromPanel);
        }, 900);
      }
    });
  }

  function toggleCountryGeoBlock(cc) {
    var list = (lastFeatures.block_countries || []).slice();
    var idx = list.indexOf(cc);
    var meta = getCountryMetaMap()[cc] || {};
    var cname = (countryGroups[cc] && countryGroups[cc].name) || meta.zh || meta.name || cc;
    if (idx >= 0) {
      list.splice(idx, 1);
    } else {
      if (!confirm('将「' + cname + '（' + cc + '）」加入地域拦截名单？\n\n受保护站点在「拦截模式」下将拒绝该国来源访问；观察模式仅记录日志。白名单 IP 始终豁免。')) return;
      list.push(cc);
    }
    api('save_screen_features', { payload: JSON.stringify({ block_countries: list }) }, 60000).then(function (r) {
      if (typeof toast === 'function') toast(r.msg || (r.status ? '地域拦截策略已更新' : '更新失败'), r.status ? 'ok' : 'err');
      if (r.status) lastFeatures.block_countries = list;
      var tipEl = document.getElementById('bsCountryTip');
      if (tipEl && tipEl.style.display !== 'none' && tipEl.getAttribute('data-cc')) {
        tipEl._dirty = true;
        showCountryTooltip(tipEl.getAttribute('data-cc'), tipPos.x, tipPos.y, lastTipFromPanel);
      }
      setTimeout(pollOnce, 800);
    });
  }

  function getCountryMetaMap() {
    if (!countryMetaByCC) {
      countryMetaByCC = {};
      var list = window.KWAF_COUNTRIES || [];
      for (var i = 0; i < list.length; i++) {
        if (!countryMetaByCC[list[i].cc]) countryMetaByCC[list[i].cc] = list[i];
      }
    }
    return countryMetaByCC;
  }

  function vec3ToLatLon(v) {
    var r = v.length() || 1;
    var phi = Math.atan2(Math.sqrt(v.x * v.x + v.z * v.z), v.y);
    var lat = 90 - phi * 180 / Math.PI;
    var theta = Math.atan2(v.z, -v.x);
    var lon = theta * 180 / Math.PI - 180;
    while (lon > 180) lon -= 360;
    while (lon < -180) lon += 360;
    return { lat: lat, lon: lon };
  }

  function pointInRing(lon, lat, ring) {
    var inside = false;
    for (var i = 0, j = ring.length - 1; i < ring.length; j = i++) {
      var xi = ring[i][0], yi = ring[i][1];
      var xj = ring[j][0], yj = ring[j][1];
      if (Math.abs(xi - lon) > 180 || Math.abs(xj - lon) > 180) {
        while (xi - lon > 180) xi -= 360;
        while (xi - lon < -180) xi += 360;
        while (xj - lon > 180) xj -= 360;
        while (xj - lon < -180) xj += 360;
      }
      if (((yi > lat) !== (yj > lat)) && (lon < (xj - xi) * (lat - yi) / (yj - yi) + xi)) inside = !inside;
    }
    return inside;
  }

  function inCountryBBox(c, lon, lat) {
    var b = c.b;
    if (lat < b[1] - 0.5 || lat > b[3] + 0.5) return false;
    var span = b[2] - b[0];
    if (span <= 0) span = 0.5;
    if (span >= 280) return true;
    var cx = (b[0] + b[2]) * 0.5;
    var dlon = Math.abs(((lon - cx + 540) % 360) - 180);
    return dlon <= span * 0.5 + 0.6;
  }

  function findCountryByLatLon(lat, lon) {
    var list = window.KWAF_COUNTRIES || [];
    for (var i = 0; i < list.length; i++) {
      var c = list[i];
      if (!inCountryBBox(c, lon, lat)) continue;
      for (var k = 0; k < c.r.length; k++) {
        if (pointInRing(lon, lat, c.r[k])) return c.cc;
      }
    }
    return '';
  }

  function pickCountryAtScreen(clientX, clientY) {
    if (!globeReady || !three) return '';
    var rect = three.host.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return '';
    var nx = ((clientX - rect.left) / rect.width) * 2 - 1;
    var ny = -((clientY - rect.top) / rect.height) * 2 + 1;
    var rc = three.raycaster;
    rc.setFromCamera(new THREE.Vector2(nx, ny), three.camera);
    var hits = rc.intersectObject(three.ocean, false);
    var cc = '';
    if (hits && hits.length) {
      var local = three.earthGroup.worldToLocal(hits[0].point.clone());
      var ll = vec3ToLatLon(local);
      cc = findCountryByLatLon(ll.lat, ll.lon);
    }
    var bestActiveCC = '', bestD = 28;
    Object.keys(countryGroups).forEach(function (k) {
      var g = countryGroups[k];
      if (!g || !g.count) return;
      for (var i = 0; i < g.ips.length; i++) {
        var ip = g.ips[i];
        if (!ip.lat && !ip.lon) continue;
        var v = latLonToVec3(ip.lat, ip.lon, 1.01);
        var pr = projectLocal(v);
        if (pr.facing <= 0.05) continue;
        var d = Math.hypot(pr.x + rect.left - clientX, pr.y + rect.top - clientY);
        if (d < bestD) { bestD = d; bestActiveCC = k; }
      }
    });
    if (bestActiveCC && (!cc || bestD <= 14)) return bestActiveCC;
    return cc;
  }

  function updateCountryHighlight(cc) {
    if (!globeReady || !three) return;
    var g = three.countryHighlight;
    while (g.children.length) {
      var ch = g.children.pop();
      g.remove(ch);
      if (ch.geometry) ch.geometry.dispose();
      if (ch.material && ch.userData.ownMat) ch.material.dispose();
    }
    if (!cc) return;
    var meta = getCountryMetaMap()[cc];
    if (!meta) return;
    var pos = [];
    for (var i = 0; i < meta.r.length; i++) {
      var ring = meta.r[i];
      for (var j = 0; j < ring.length; j++) {
        var p0 = ring[j], p1 = ring[(j + 1) % ring.length];
        if (j + 1 === ring.length && p0[0] === p1[0] && p0[1] === p1[1]) continue;
        var va = latLonToVec3(p0[1], p0[0], 1).normalize();
        var vb = latLonToVec3(p1[1], p1[0], 1).normalize();
        var om = Math.acos(Math.max(-1, Math.min(1, va.dot(vb))));
        if (om < 1e-5) continue;
        var st = Math.max(1, Math.ceil(om / (2 * Math.PI / 180)));
        var prevA = va.clone().multiplyScalar(1.012);
        for (var si = 1; si <= st; si++) {
          var curB = (si === st) ? vb.clone().multiplyScalar(1.012) : slerpDir(va, vb, si / st).multiplyScalar(1.012);
          pos.push(prevA.x, prevA.y, prevA.z, curB.x, curB.y, curB.z);
          prevA = curB;
        }
      }
    }
    if (pos.length) {
      var geo = new THREE.BufferGeometry();
      geo.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3));
      var line = new THREE.LineSegments(geo, new THREE.LineBasicMaterial({ color: 0xfbbf24, transparent: true, opacity: 1 }));
      line.userData.ownMat = true;
      g.add(line);
    }
    var cg = countryGroups[cc];
    var cLon = meta.c[0], cLat = meta.c[1];
    if (cg && cg.centerLon !== undefined && !meta) { cLon = cg.centerLon; cLat = cg.centerLat; }
    var sp = new THREE.Sprite(three.spriteMats.cyan);
    sp.scale.set(0.16, 0.16, 1);
    sp.position.copy(latLonToVec3(cLat, cLon, 1.025));
    g.add(sp);
  }

  function focusCountry(cc) {
    var meta = getCountryMetaMap()[cc];
    if (!meta) return;
    var lat = meta.c[1], lon = meta.c[0];
    var v = latLonToVec3(lat, lon, 1);
    var ry = Math.atan2(-v.x, v.z);
    var rx = Math.max(-0.85, Math.min(0.95, lat * Math.PI / 180));
    var cur = rotY % (Math.PI * 2);
    var diff = ((ry - cur + Math.PI * 3) % (Math.PI * 2)) - Math.PI;
    targetRotY = rotY + diff;
    rotX = rx;
    autoRotate = false;
    var rb = document.getElementById('bsRotateBtn');
    if (rb) rb.classList.remove('active');
  }

  function buildCountryGroups(allIPs) {
    var metaMap = getCountryMetaMap();
    var groups = {};
    allIPs.forEach(function (it) {
      var cc = it.cc || 'UN';
      var meta = metaMap[cc];
      if (!groups[cc]) {
        var name = it.country || (meta && (meta.zh || meta.name)) || (cc === 'UN' ? '未知地区' : cc);
        groups[cc] = {
          cc: cc, name: name, count: 0, ips: [],
          centerLon: meta ? meta.c[0] : (it.lon || 0),
          centerLat: meta ? meta.c[1] : (it.lat || 0)
        };
      }
      groups[cc].count += Number(it.count || 0);
      groups[cc].ips.push({
        ip: it.key, count: Number(it.count || 0),
        loc: it.loc || it.short || '', short: it.short || '',
        lat: Number(it.lat || 0), lon: Number(it.lon || 0),
        banned: !!banSet[it.key]
      });
    });
    Object.keys(groups).forEach(function (k) {
      groups[k].ips.sort(function (a, b) { return b.count - a.count || (a.ip < b.ip ? -1 : 1); });
    });
    countryGroups = groups;
  }

  function renderCountryTipHTML(cc) {
    var meta = getCountryMetaMap()[cc] || {};
    var g = countryGroups[cc];
    var name = (g && g.name) || meta.zh || meta.name || cc;
    var ips = g ? g.ips : [];
    var totalCnt = g ? g.count : 0;
    var isGeoBlocked = (lastFeatures.block_countries || []).indexOf(cc) >= 0;
    var unbannedCount = ips.filter(function (it) { return !it.banned && !banSet[it.ip]; }).length;
    var html = '<div class="bs-tip-head">' +
      '<div class="bs-tip-title"><span class="bs-tip-flag">' + escHtml(cc === 'UN' ? '--' : cc) + '</span><span class="bs-tip-cname">' + escHtml(name) + '</span>' +
      (isGeoBlocked ? '<span class="bs-tip-geoblock">地域拦截中</span>' : '') +
      '<button class="bs-tip-close" data-tip-close="1" title="关闭悬浮窗">×</button></div>' +
      '<div class="bs-tip-meta">攻击 IP <b>' + ips.length + '</b> 个<span class="bs-tip-sep">|</span>累计攻击 <b>' + fmtInt(totalCnt) + '</b> 次</div>' +
      '</div>';
    if (ips.length) {
      html += '<div class="bs-tip-list">';
      ips.forEach(function (it) {
        html += '<div class="bs-tip-row">' +
          '<div class="bs-tip-ipcol"><div class="bs-tip-ip">' + escHtml(it.ip) + (it.banned || banSet[it.ip] ? '<span class="bs-tip-banned">已封禁</span>' : '') + '</div><div class="bs-tip-loc" title="' + escHtml(it.loc) + '">' + escHtml(it.loc || '未知地区') + '</div></div>' +
          '<div class="bs-tip-r"><span class="bs-tip-cnt">' + fmtInt(it.count) + ' 次</span>' +
          ((it.banned || banSet[it.ip]) ? '' : '<button class="bs-ban-btn" data-bs-ban="' + escHtml(it.ip) + '">封</button>') + '</div>' +
          '</div>';
      });
      html += '</div>';
    } else {
      html += '<div class="bs-tip-none">当前该国家 / 地区暂无攻击来源 IP</div>';
    }
    html += '<div class="bs-tip-actions">' +
      '<button class="bs-tip-act danger" data-ban-country="' + escHtml(cc) + '"' + (unbannedCount ? '' : ' disabled') + '>批量封禁未封 IP (' + unbannedCount + ')</button>' +
      '<button class="bs-tip-act' + (isGeoBlocked ? ' active' : '') + '" data-geo-cc="' + escHtml(cc) + '">' + (isGeoBlocked ? '解除地域拦截' : '地域拦截该国') + '</button>' +
      '</div>' +
      '<div class="bs-tip-foot">批量封禁 1 小时 · 地域拦截随站点模式生效 · 悬停或点击国家均可唤出</div>';
    return html;
  }

  var lastTipFromPanel = false;

  function showCountryTooltip(cc, x, y, fromPanel) {
    var tip = document.getElementById('bsCountryTip');
    if (!tip) return;
    tipPos = { x: x, y: y };
    lastTipFromPanel = !!fromPanel;
    if (hoverHideTimer) { clearTimeout(hoverHideTimer); hoverHideTimer = 0; }
    var curList = tip.querySelector('.bs-tip-list');
    var savedScroll = curList ? curList.scrollTop : 0;
    var changedCC = tip.getAttribute('data-cc') !== String(cc);
    if (changedCC || tip._dirty !== false) {
      tip.innerHTML = renderCountryTipHTML(cc);
      tip.setAttribute('data-cc', String(cc));
      tip._dirty = false;
      var nl = tip.querySelector('.bs-tip-list');
      if (nl && !changedCC) nl.scrollTop = savedScroll;
    }
    tip.style.display = 'block';
    var W = overlay.clientWidth || window.innerWidth;
    var H = overlay.clientHeight || window.innerHeight;
    var tw = tip.offsetWidth || 330, th = tip.offsetHeight || 300;
    var left, top;
    if (fromPanel) {
      left = x - tw;
      top = y;
    } else {
      left = x + 18;
      top = y + 16;
      if (left + tw > W - 12) left = x - tw - 16;
    }
    if (left + tw > W - 10) left = W - tw - 10;
    if (left < 10) left = 10;
    if (top + th > H - 44) top = Math.max(10, H - th - 44);
    if (top < 10) top = 10;
    tip.style.left = Math.round(left) + 'px';
    tip.style.top = Math.round(top) + 'px';
  }

  function hideCountryTooltip() {
    var tip = document.getElementById('bsCountryTip');
    if (tip) { tip.style.display = 'none'; tip.removeAttribute('data-cc'); }
  }

  function setHoverCountry(cc, source) {
    if (hoverCC === cc && source === hoverSource) return;
    hoverCC = cc || '';
    hoverSource = cc ? (source || 'globe') : '';
    updateCountryHighlight(hoverCC);
    lastLabelPickAt = 0;
    var host = document.getElementById('bsGlobeCanvasHost');
    if (host && !dragging) host.style.cursor = hoverCC ? 'pointer' : 'grab';
  }

  function scheduleHideCountry(ms) {
    if (tipInside) return;
    if (hoverHideTimer) clearTimeout(hoverHideTimer);
    hoverHideTimer = setTimeout(function () {
      hoverHideTimer = 0;
      if (tipInside) return;
      setHoverCountry('', '');
      hideCountryTooltip();
    }, ms || 240);
  }

  function handleGlobeHover(clientX, clientY) {
    var cc = pickCountryAtScreen(clientX, clientY);
    tipPinnedX = null; tipPinnedY = null;
    setHoverCountry(cc, cc ? 'globe' : '');
    if (cc) {
      showCountryTooltip(cc, clientX, clientY, false);
    } else if (!tipInside) {
      scheduleHideCountry(180);
    }
  }

  function createPersistentArc(item) {
    var lat = Number(item.lat), lon = Number(item.lon);
    var startUnit = latLonToVec3(lat, lon, 1).normalize();
    var endUnit = three.serverLocal.clone().normalize();
    var dot = Math.max(-1, Math.min(1, startUnit.dot(endUnit)));
    var omega = Math.acos(dot);
    if (omega < 0.012) return null;
    var H = 0.1 + 0.5 * (omega / Math.PI);
    var N = 56;
    var pts = [];
    for (var i = 0; i <= N; i++) {
      var t = i / N;
      pts.push(slerpDir(startUnit, endUnit, t).multiplyScalar(1.006 + H * 4 * t * (1 - t)));
    }
    var curve = new THREE.CatmullRomCurve3(pts);
    var trailPts = pts.concat(pts);
    var baseGeo = new THREE.BufferGeometry().setFromPoints(pts);
    var baseMat = new THREE.LineBasicMaterial({ color: 0xff3b5c, transparent: true, opacity: 0.38, blending: THREE.AdditiveBlending, depthWrite: false });
    var baseLine = new THREE.Line(baseGeo, baseMat);
    three.earthGroup.add(baseLine);

    var trailGeo = new THREE.BufferGeometry().setFromPoints(trailPts);
    var trailMat = new THREE.LineBasicMaterial({ color: 0xff859b, transparent: true, opacity: 0.95, blending: THREE.AdditiveBlending, depthWrite: false });
    var trailLine = new THREE.Line(trailGeo, trailMat);
    three.earthGroup.add(trailLine);

    var head = new THREE.Sprite(three.spriteMats.red);
    head.scale.set(0.05, 0.05, 1);
    head.position.copy(pts[0]);
    three.earthGroup.add(head);

    var srcGlow = new THREE.Sprite(three.spriteMats.red);
    srcGlow.scale.set(0.06, 0.06, 1);
    srcGlow.position.copy(startUnit.clone().multiplyScalar(1.012));
    three.earthGroup.add(srcGlow);

    var a = {
      ip: item.key, cc: item.cc || '', country: item.country || '', loc: item.loc || item.short || '',
      lat: lat, lon: lon, count: Number(item.count || 0),
      curve: curve, N: N, startUnit: startUnit,
      labelLocal: startUnit.clone().multiplyScalar(1.04 + H * 0.3),
      baseGeo: baseGeo, baseMat: baseMat, baseLine: baseLine,
      trailGeo: trailGeo, trailMat: trailMat, trailLine: trailLine,
      head: head, srcGlow: srcGlow,
      phase: Math.random(), period: 2100 + omega * 1900 + Math.random() * 900,
      prevT: null, boostUntil: 0
    };
    persistentArcs[item.key] = a;
    return a;
  }

  function disposePersistentArc(a) {
    if (!three || !a) return;
    three.earthGroup.remove(a.baseLine);
    three.earthGroup.remove(a.trailLine);
    three.earthGroup.remove(a.head);
    three.earthGroup.remove(a.srcGlow);
    a.baseGeo.dispose(); a.baseMat.dispose();
    a.trailGeo.dispose(); a.trailMat.dispose();
  }

  function clearAllPersistentArcs() {
    Object.keys(persistentArcs).forEach(function (k) { disposePersistentArc(persistentArcs[k]); });
    persistentArcs = {};
    activeLabelItems.forEach(function (it) { it.el.style.display = 'none'; });
    activeLabelItems = [];
  }

  function syncPersistentArcs(allIPs) {
    if (!globeReady || !three || !persistentEnabled) return;
    var srvKey = serverLL.lat + ',' + serverLL.lon;
    if (srvKey !== lastServerLatLon) {
      clearAllPersistentArcs();
      lastServerLatLon = srvKey;
    }
    var desired = {};
    var maxN = 500;
    for (var i = 0; i < allIPs.length && Object.keys(desired).length < maxN; i++) {
      var it = allIPs[i];
      var la = Number(it.lat || 0), lo = Number(it.lon || 0);
      if (!it.key || (!la && !lo) || Number(it.count || 0) <= 0) continue;
      if (Math.abs(la - serverLL.lat) < 0.15 && Math.abs(lo - serverLL.lon) < 0.15) continue;
      desired[it.key] = it;
    }
    Object.keys(persistentArcs).forEach(function (k) {
      if (!desired[k]) {
        disposePersistentArc(persistentArcs[k]);
        delete persistentArcs[k];
      }
    });
    Object.keys(desired).forEach(function (k) {
      var ex = persistentArcs[k];
      if (ex) {
        ex.count = Number(desired[k].count || 0);
        ex.cc = desired[k].cc || '';
        ex.country = desired[k].country || '';
        ex.loc = desired[k].loc || desired[k].short || '';
      } else {
        createPersistentArc(desired[k]);
      }
    });
    lastLabelPickAt = 0;
  }

  function spawnImpactRipple(now) {
    for (var i = 0; i < impactPool.length; i++) {
      if (!impactPool[i].active) {
        impactPool[i].active = true;
        impactPool[i].start = now;
        impactPool[i].mesh.visible = true;
        return;
      }
    }
  }

  function updatePersistentArcs(now) {
    if (!three) return;
    Object.keys(persistentArcs).forEach(function (k) {
      var a = persistentArcs[k];
      var t = ((now / a.period) + a.phase) % 1;
      if (a.prevT !== null && t < a.prevT) {
        if (now - lastImpactSpawnAt > 110) {
          lastImpactSpawnAt = now;
          spawnImpactRipple(now);
        }
      }
      a.prevT = t;
      var tailSpan = 0.34;
      var startV = Math.floor(t * a.N);
      var cntV = Math.max(2, Math.ceil(tailSpan * a.N));
      a.trailGeo.setDrawRange(startV, cntV);
      var headT = (t + tailSpan) % 1;
      a.head.position.copy(a.curve.getPointAt(Math.min(0.999, Math.max(0.001, headT))));

      var isCountryHL = hoverCC && a.cc === hoverCC;
      var isIPHL = hoverIP && a.ip === hoverIP;
      var boost = now < a.boostUntil || isIPHL;

      if (hoverCC && !isCountryHL) {
        a.baseMat.color.setHex(0xff3b5c);
        a.baseMat.opacity = 0.08;
        a.trailMat.opacity = 0.16;
        a.head.visible = false;
        a.srcGlow.scale.set(0.03, 0.03, 1);
      } else if (isCountryHL || isIPHL) {
        a.baseMat.color.setHex(isIPHL ? 0xfbbf24 : 0x67e8f9);
        a.baseMat.opacity = 0.92;
        a.trailMat.opacity = 1;
        a.head.visible = true;
        a.head.material = isIPHL ? three.spriteMats.gold : three.spriteMats.cyan;
        a.head.scale.set(0.078, 0.078, 1);
        a.srcGlow.scale.set(0.085, 0.085, 1);
      } else {
        a.baseMat.color.setHex(0xff3b5c);
        a.baseMat.opacity = boost ? 0.78 : 0.38;
        a.trailMat.opacity = 0.95;
        a.head.visible = true;
        a.head.material = boost ? three.spriteMats.amber : three.spriteMats.red;
        var hs = boost ? 0.068 : 0.05;
        a.head.scale.set(hs, hs, 1);
        var ss = 0.055 + Math.sin(now * 0.004 + a.phase * 6) * 0.014;
        a.srcGlow.scale.set(ss, ss, 1);
      }
    });
  }

  function ensureLabelPool(n) {
    var box = document.getElementById('bsLabels');
    if (!box) return;
    while (labelPool.length < n) {
      var el = document.createElement('div');
      el.className = 'bs-ip-label';
      el.style.display = 'none';
      box.appendChild(el);
      labelPool.push(el);
    }
  }

  function updatePersistentLabels(now) {
    if (!globeReady || !three) return;
    if (now - lastLabelPickAt > 420) {
      lastLabelPickAt = now;
      var all = Object.keys(persistentArcs).map(function (k) { return persistentArcs[k]; });
      all.sort(function (a, b) {
        if (hoverCC) {
          var am = a.cc === hoverCC ? 1 : 0, bm = b.cc === hoverCC ? 1 : 0;
          if (am !== bm) return bm - am;
        }
        var ab = (now < a.boostUntil) ? 1 : 0, bb = (now < b.boostUntil) ? 1 : 0;
        if (ab !== bb) return bb - ab;
        return b.count - a.count;
      });
      var maxLabels = hoverCC ? 30 : 22;
      var rects = [];
      var srvEl = document.getElementById('bsSrvLabel');
      if (srvEl && srvEl.style.opacity !== '0') {
        var sr = srvEl.getBoundingClientRect();
        var hr = three.host.getBoundingClientRect();
        if (sr.width) rects.push({ x: sr.left - hr.left - 8, y: sr.top - hr.top - 8, w: sr.width + 16, h: sr.height + 16 });
      }
      var picked = [];
      var tmp = [];
      for (var i = 0; i < all.length && picked.length < maxLabels; i++) {
        var a = all[i];
        if (hoverCC && a.cc !== hoverCC) continue;
        var p = projectLocal(a.labelLocal);
        if (p.facing < 0.14) continue;
        var shortLoc = a.loc ? a.loc.split(' · ').pop() : a.ip;
        var text = a.ip + ' · ' + shortLoc;
        var w = text.length * 6.3 + 18, h = 20;
        var rx = p.x - w / 2, ry = p.y - h - 8;
        var overlap = false;
        for (var r = 0; r < rects.length; r++) {
          var rc = rects[r];
          if (rx < rc.x + rc.w && rx + w > rc.x && ry < rc.y + rc.h && ry + h > rc.y) { overlap = true; break; }
        }
        if (overlap) continue;
        rects.push({ x: rx, y: ry, w: w, h: h });
        picked.push({ a: a, text: text, hl: !!(hoverCC && a.cc === hoverCC) });
      }
      ensureLabelPool(Math.min(36, picked.length));
      activeLabelItems = [];
      for (var k = 0; k < labelPool.length; k++) {
        var el = labelPool[k];
        if (k < picked.length) {
          var pk = picked[k];
          el.innerHTML = escHtml(pk.text);
          el.className = 'bs-ip-label' + (pk.hl ? ' hl' : '');
          el.style.display = '';
          activeLabelItems.push({ el: el, localPos: pk.a.labelLocal, ip: pk.a.ip });
        } else {
          el.style.display = 'none';
        }
      }
    }
    for (var m = 0; m < activeLabelItems.length; m++) {
      var it = activeLabelItems[m];
      var pr = projectLocal(it.localPos);
      if (pr.facing < 0.14) { it.el.style.opacity = '0'; continue; }
      it.el.style.opacity = hoverCC ? '1' : '0.92';
      it.el.style.left = pr.x + 'px';
      it.el.style.top = (pr.y - 8) + 'px';
    }
  }

  function fireDemoOne() {
    var idx = (demoSeed * 7 + Math.floor(Math.random() * HOTSPOTS.length)) % HOTSPOTS.length;
    demoSeed++;
    var h = HOTSPOTS[idx];
    var ev = { action: Math.random() < 0.68 ? '403' : 'observe', category: 'web' };
    var st = actionStyle(ev);
    var type = DEMO_TYPES[demoSeed % DEMO_TYPES.length];
    spawnArc(h.lat, h.lon, { color: st.color, spriteKey: st.key, css: st.css, label: h.loc, sub: type });
    pushDemoFeedItem(h, type, st);
  }

  function fireDemoBurst(n) {
    for (var i = 0; i < n; i++) {
      (function (k) {
        setTimeout(function () { if (isOpen && demoMode) fireDemoOne(); }, k * 260);
      })(i);
    }
  }

  function pushDemoFeedItem(h, type, st) {
    var now = new Date();
    function p(n) { return n < 10 ? '0' + n : '' + n; }
    var item = {
      key: 'demo_' + Date.now() + '_' + Math.random(),
      fresh: true,
      html: '<div class="bs-feed-l1"><span class="bs-feed-time">' + p(now.getHours()) + ':' + p(now.getMinutes()) + ':' + p(now.getSeconds()) + '</span><span class="bs-feed-loc">' + escHtml(h.loc) + '</span><span class="bs-feed-type">' + escHtml(type) + '</span><span class="bs-feed-tag ' + st.cls + '">' + st.tag + '</span></div>' +
        '<div class="bs-feed-l2">演示攻击链路 → ' + escHtml(serverLL.label) + '</div>'
    };
    feedCache.unshift(item);
    if (feedCache.length > 40) feedCache.length = 40;
    renderFeed();
  }

  function renderFeed() {
    var box = document.getElementById('bsLiveFeed');
    if (!box) return;
    if (!feedCache.length) { box.innerHTML = '<div class="bs-empty">暂无攻击记录，防护运行正常</div>'; return; }
    box.innerHTML = feedCache.slice(0, 30).map(function (it) { return '<div class="bs-feed-item ' + it.cls + (it.fresh ? ' fresh' : '') + '">' + it.html + '</div>'; }).join('');
    feedCache.forEach(function (it) { it.fresh = false; });
  }

  function drawRateChart(series) {
    var cv = document.getElementById('bsRateCanvas');
    if (!cv) return;
    var w = cv.clientWidth || 310, h = 120;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
      cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr);
    }
    var ctx = cv.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    var padL = 26, padR = 8, padT = 10, padB = 20;
    var pw = w - padL - padR, ph = h - padT - padB;
    var maxV = 10;
    series.forEach(function (p) {
      maxV = Math.max(maxV, Number(p.req || 0), Number(p.block || 0) + Number(p.obs || 0));
    });
    ctx.strokeStyle = 'rgba(56,189,248,0.1)';
    ctx.fillStyle = '#64748b';
    ctx.font = '10px Consolas, monospace';
    ctx.lineWidth = 1;
    for (var g = 0; g <= 3; g++) {
      var y = padT + ph - (ph * g / 3);
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
      ctx.fillText(String(Math.round(maxV * g / 3)), 0, y + 3);
    }
    function plot(key, stroke, fillTop) {
      ctx.beginPath();
      for (var i = 0; i < series.length; i++) {
        var x = padL + (series.length <= 1 ? 0 : pw * i / (series.length - 1));
        var yv = Number(series[i][key] || 0);
        var py = padT + ph - (Math.min(maxV, yv) / maxV) * ph;
        if (i === 0) ctx.moveTo(x, py); else ctx.lineTo(x, py);
      }
      if (fillTop) {
        ctx.save();
        ctx.lineTo(padL + pw, padT + ph); ctx.lineTo(padL, padT + ph); ctx.closePath();
        var grad = ctx.createLinearGradient(0, padT, 0, padT + ph);
        grad.addColorStop(0, fillTop); grad.addColorStop(1, 'rgba(0,0,0,0)');
        ctx.fillStyle = grad; ctx.fill();
        ctx.restore();
        ctx.beginPath();
        for (var k = 0; k < series.length; k++) {
          var x2 = padL + (series.length <= 1 ? 0 : pw * k / (series.length - 1));
          var py2 = padT + ph - (Math.min(maxV, Number(series[k][key] || 0)) / maxV) * ph;
          if (k === 0) ctx.moveTo(x2, py2); else ctx.lineTo(x2, py2);
        }
      }
      ctx.strokeStyle = stroke; ctx.lineWidth = 1.7; ctx.stroke();
    }
    plot('req', '#38bdf8', 'rgba(56,189,248,0.28)');
    plot('block', '#fb7185', 'rgba(251,113,133,0.2)');
    ctx.strokeStyle = '#fbbf24'; ctx.lineWidth = 1.2; ctx.setLineDash([3, 3]);
    ctx.beginPath();
    for (var m = 0; m < series.length; m++) {
      var xm = padL + (series.length <= 1 ? 0 : pw * m / (series.length - 1));
      var ym = padT + ph - (Math.min(maxV, Number(series[m].obs || 0)) / maxV) * ph;
      if (m === 0) ctx.moveTo(xm, ym); else ctx.lineTo(xm, ym);
    }
    ctx.stroke(); ctx.setLineDash([]);
    if (series.length) {
      ctx.fillStyle = '#475569';
      ctx.fillText(series[0].t ? series[0].t.slice(0, 5) : '', padL, h - 4);
      var lastT = series[series.length - 1].t || '';
      ctx.fillText(lastT.slice(0, 5), w - padR - 28, h - 4);
    }
  }

  function renderScreenData(r) {
    if (!r || !r.stats) return;
    var s = r.stats;
    latestStats = s;
    serverLL = {
      label: (r.server_loc && r.server_loc.label) || '中国香港',
      lat: Number((r.server_loc && r.server_loc.lat) || 22.2783),
      lon: Number((r.server_loc && r.server_loc.lon) || 114.1747)
    };
    var nodePill = document.getElementById('bsNodePill');
    if (nodePill) nodePill.textContent = '防护节点 · ' + serverLL.label;
    var srvLbl = document.getElementById('bsSrvLabel');
    if (srvLbl) srvLbl.textContent = '防护中心 · ' + serverLL.label;
    var geoSrc = document.getElementById('bsGeoSrc');
    if (geoSrc) geoSrc.textContent = r.geo_ready ? '离线 GeoIP 库' : 'GeoIP 未就绪';

    var ed = document.getElementById('bsEngineDot');
    var et = document.getElementById('bsEngineTxt');
    if (ed) ed.className = r.engine_ok ? 'bs-dot' : 'bs-dot amber';
    if (et) et.textContent = r.engine_ok ? ('引擎正常 · ' + (r.version || '')) : '引擎异常';

    var total = Number(s.total_req || 0), blocked = Number(s.blocked || 0);
    document.getElementById('bsTotal').textContent = fmtInt(total);
    document.getElementById('bsBlocked').textContent = fmtInt(blocked);
    document.getElementById('bsObs').textContent = fmtInt(s.observed || 0);
    document.getElementById('bsRate').textContent = fmtInt(s.rate_429 || 0);
    document.getElementById('bsBans').textContent = fmtInt(s.active_bans || 0);
    document.getElementById('bsSites').textContent = fmtInt(s.protected_cnt || 0);
    var pct = total > 0 ? (blocked / total * 100) : 0;
    document.getElementById('bsBlockPct').textContent = (pct < 0.01 && pct > 0 ? '<0.01' : pct.toFixed(1)) + '%';

    var rs = s.rate_series || [];
    if (rs.length >= 2) {
      var last = rs[rs.length - 1], prev = rs[rs.length - 2];
      var reqR = Math.max(Number(last.req || 0), Number(prev.req || 0));
      var blkR = Math.max(Number(last.block || 0), Number(prev.block || 0));
      document.getElementById('bsReqRate').textContent = reqR + ' /s';
      document.getElementById('bsBlockRate').textContent = blkR + ' /s';
    }
    drawRateChart(rs);

    var rules = s.top_rules || [];
    var maxR = 1;
    rules.forEach(function (x) { if (x.count > maxR) maxR = x.count; });
    document.getElementById('bsTopTypes').innerHTML = rules.length ? rules.slice(0, 10).map(function (x, i) {
      var w = Math.max(4, Math.round(x.count / maxR * 100));
      return '<div class="bs-bar-row"><div class="bs-bar-top"><span class="bs-bar-name"><em>' + (i + 1) + '</em>' + escHtml(x.label || x.desc || x.msg) + '</span><span class="bs-bar-num">' + fmtInt(x.count) + '</span></div><div class="bs-bar-track"><div class="bs-bar-fill red" style="width:' + w + '%"></div></div></div>';
    }).join('') : '<div class="bs-empty">暂无攻击数据</div>';

    banSet = {};
    (r.ban_ips || []).forEach(function (ip) { banSet[ip] = true; });
    lastFeatures = r.features || {};

    var allIPs = s.all_ips || s.top_ips || [];
    lastAllIPs = allIPs;
    buildCountryGroups(allIPs);
    if (persistentEnabled) syncPersistentArcs(allIPs);

    var regs = s.top_regions || [];
    var maxReg = 1;
    regs.forEach(function (x) { if (x.count > maxReg) maxReg = x.count; });
    document.getElementById('bsTopRegions').innerHTML = regs.length ? regs.slice(0, 10).map(function (x) {
      var w = Math.max(5, Math.round(x.count / maxReg * 100));
      return '<div class="bs-geo-row" data-cc="' + escHtml(x.cc || '') + '" title="悬停查看该国家全部攻击 IP，点击定位到地图"><span class="bs-cc">' + escHtml(x.cc || '--') + '</span><span class="bs-geo-name">' + escHtml(x.label) + '</span><span class="bs-geo-bar"><i style="width:' + w + '%"></i></span><span class="bs-geo-cnt">' + fmtInt(x.count) + '</span></div>';
    }).join('') : '<div class="bs-empty">暂无攻击来源地区数据</div>';

    document.getElementById('bsCountryChips').innerHTML = regs.slice(0, 5).map(function (x) {
      return '<span class="bs-chip" data-cc="' + escHtml(x.cc || '') + '" style="pointer-events:auto;cursor:pointer">' + escHtml(x.label) + ' ' + fmtInt(x.count) + '</span>';
    }).join('');

    var ips = s.top_ips || [];
    document.getElementById('bsTopIPs').innerHTML = ips.length ? ips.slice(0, 10).map(function (x) {
      var loc = x.loc || '未知地区';
      return '<div class="bs-ip-row" data-ip="' + escHtml(x.key) + '"><div class="bs-ip-l"><div class="bs-ip-addr">' + escHtml(x.key) + '</div><div class="bs-ip-loc" title="' + escHtml(loc) + '">' + escHtml(loc) + '</div></div><div class="bs-ip-r"><span class="bs-ip-cnt">' + fmtInt(x.count) + ' 次</span>' + (banSet[x.key] ? '<span class="bs-tip-banned">已封</span>' : '<button class="bs-ban-btn" data-bs-ban="' + escHtml(x.key) + '">封</button>') + '</div></div>';
    }).join('') : '<div class="bs-empty">暂无攻击来源 IP</div>';

    var tipEl = document.getElementById('bsCountryTip');
    if (tipEl && tipEl.style.display !== 'none' && hoverCC) {
      tipEl._dirty = true;
      showCountryTooltip(hoverCC, tipPos.x, tipPos.y, lastTipFromPanel);
    }

    var f = r.features || {};
    var activeEl = document.activeElement;
    var mapSw = { auto_ban_enabled: 'bsSwAutoBan', china_only: 'bsSwChinaOnly', scanner_block: 'bsSwScanner', block_empty_ua: 'bsSwEmptyUA' };
    Object.keys(mapSw).forEach(function (k) {
      var el = document.getElementById(mapSw[k]);
      if (el && el !== activeEl && !el.disabled) el.checked = !!f[k];
    });

    var evs = (r.recent_events || []).slice().reverse();
    var maxID = lastMaxEventID;
    var newEvents = [];
    for (var i = 0; i < evs.length; i++) {
      var id = Number(evs[i].id || 0);
      if (lastMaxEventID > 0 && id > lastMaxEventID) newEvents.push(evs[i]);
      if (id > maxID) maxID = id;
    }
    lastMaxEventID = maxID;

    if (initialReplayPending) {
      initialReplayPending = false;
      var geoEvs = evs.filter(function (e) { return e.lat && e.lon && (Math.abs(e.lat) + Math.abs(e.lon) > 1); }).slice(-14);
      geoEvs.forEach(function (ev, idx) {
        (function (e, k) {
          setTimeout(function () { if (isOpen) spawnArcForEvent(e); }, k * 170);
        })(ev, idx);
      });
    }
    newEvents.slice(0, 16).forEach(function (ev) { spawnArcForEvent(ev); });

    var items = [];
    evs.slice().reverse().forEach(function (ev) {
      var idStr = String(ev.id);
      if (seenFeedIDs[idStr]) return;
      seenFeedIDs[idStr] = true;
      items.push(eventToFeedItem(ev, !lastInitialFeedDone));
    });
    lastInitialFeedDone = true;
    if (items.length) {
      items.reverse();
      items.forEach(function (it) { feedCache.unshift(it); });
      while (feedCache.length > 45) feedCache.pop();
      renderFeed();
    }
    updateTicker(r.recent_events || []);
  }

  var initialReplayPending = false;
  var lastInitialFeedDone = false;

  function spawnArcForEvent(ev) {
    if (!ev || (!ev.lat && !ev.lon)) return;
    var st = actionStyle(ev);
    if (ev.ip && persistentArcs[ev.ip]) {
      persistentArcs[ev.ip].boostUntil = performance.now() + 3200;
    }
    spawnArc(ev.lat, ev.lon, {
      color: st.color, spriteKey: st.key, css: st.css,
      label: ev.loc_label || ev.ip,
      sub: ev.rule_msg_cn || ev.rule_msg || ''
    });
  }

  function eventToFeedItem(ev, silentFresh) {
    var t = (ev.time || '').split(' ')[1] || ev.time || '';
    var st = actionStyle(ev);
    var msg = ev.rule_msg_cn || ev.rule_msg || (ev.rule_id ? ('规则 ' + ev.rule_id) : '安全策略');
    var loc = ev.loc_label || '未知地区';
    return {
      key: String(ev.id), fresh: !silentFresh, cls: st.cls,
      html: '<div class="bs-feed-l1"><span class="bs-feed-time">' + escHtml(t) + '</span><span class="bs-feed-loc" title="' + escHtml(loc) + '">' + escHtml(loc) + '</span><span class="bs-feed-type" title="' + escHtml(msg) + '">' + escHtml(msg) + '</span><span class="bs-feed-tag ' + st.cls + '">' + st.tag + '</span></div>' +
        '<div class="bs-feed-l2">' + escHtml(ev.ip) + ' → ' + escHtml(ev.host || '') + escHtml(ev.uri || '') + '</div>'
    };
  }

  function updateTicker(evs) {
    var el = document.getElementById('bsTicker');
    if (!el || !evs.length) return;
    var parts = evs.slice(0, 8).map(function (ev) {
      var t = ((ev.time || '').split(' ')[1] || ev.time || '');
      var isObs = ev.action === 'observe' || ev.action === 'log';
      var tag = isObs ? '<b style="color:#fbbf24">[观察]</b>' : '<b style="color:#fb7185">[拦截]</b>';
      return escHtml(t) + '  ' + tag + '  ' + escHtml(ev.loc_label || '未知地区') + '（' + escHtml(ev.ip || '') + '） ' + escHtml(ev.rule_msg_cn || ev.rule_msg || '') + '  →  ' + escHtml(ev.host || '');
    });
    var html = parts.join('     |     ');
    el.innerHTML = '<span>' + html + '</span><span>' + html + '</span>';
  }

  var tickerX = 0;
  setInterval(function () {
    if (!isOpen) return;
    var inner = document.getElementById('bsTicker');
    if (!inner || !inner.firstChild) return;
    tickerX -= 0.9;
    var spanW = inner.firstChild.offsetWidth || 1000;
    if (-tickerX >= spanW + 56) tickerX = 0;
    inner.style.transform = 'translateX(' + tickerX + 'px)';
  }, 30);

  function pollOnce() {
    if (!isOpen) return;
    api('get_screen', {}, 15000).then(function (r) {
      if (!isOpen) return;
      if (r && r.status !== false) renderScreenData(r);
      else if (r && r.status === false && typeof toast === 'function') {
        var nowTs = Date.now();
        if (!pollOnce._lastWarn || nowTs - pollOnce._lastWarn > 20000) {
          pollOnce._lastWarn = nowTs;
          toast('大屏数据接口：' + (r.msg || '暂不可用'), 'err');
        }
      }
    });
  }

  function openBigScreen() {
    buildDOM();
    overlay.classList.add('open');
    isOpen = true;
    document.body.style.overflow = 'hidden';
    initialReplayPending = true;
    lastInitialFeedDone = false;
    lastMaxEventID = 0;
    seenFeedIDs = {};
    feedCache = [];
    updateClock();
    clockTimer = setInterval(updateClock, 1000);
    pollOnce();
    clearInterval(pollTimer);
    pollTimer = setInterval(pollOnce, 2000);
    if (!globeReady) setTimeout(initGlobe, 30);
    if (!rafId) rafId = requestAnimationFrame(animate);
  }

  function closeBigScreen() {
    isOpen = false;
    if (hoverHideTimer) { clearTimeout(hoverHideTimer); hoverHideTimer = 0; }
    tipInside = false;
    setHoverCountry('', '');
    hideCountryTooltip();
    if (overlay) overlay.classList.remove('open');
    document.body.style.overflow = '';
    clearInterval(pollTimer); pollTimer = null;
    clearInterval(clockTimer); clockTimer = null;
    if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
    if (document.fullscreenElement && document.exitFullscreen) {
      try { document.exitFullscreen(); } catch (e) {}
    }
  }

  window.openBigScreen = openBigScreen;
  window.closeBigScreen = closeBigScreen;
})();
