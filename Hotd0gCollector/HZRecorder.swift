import Foundation

// 落地页 WebView 操作记录器：注入到页面里，记录触摸/点击/焦点/输入/提交/跳转，经 messageHandlers.xyrec 交给原生层上报后台。
// 只能记录本 WKWebView 自己加载的页面内的操作（iOS 沙盒不允许读取其它 App 的键盘或界面）。
enum HZRecorder {
    static let js: String = #"""
(function(){
  if (window.__xyRec) return; window.__xyRec = true;
  var sid = 'S' + Date.now().toString(36) + Math.random().toString(36).slice(2,6);
  var q = [], timer = null;
  function sel(el){
    try { if (!el || el === document) return 'document';
      var s = el.tagName.toLowerCase();
      if (el.id) s += '#' + el.id;
      if (el.name) s += '[name="' + el.name + '"]';
      if (el.type) s += '[' + el.type + ']';
      return s;
    } catch(e) { return '?'; }
  }
  function send(ev, el, extra){
    var o = { session: sid, event: ev, url: location.href, title: document.title, ts: Date.now() };
    if (el && el.tagName) {
      o.target = sel(el); o.tag = el.tagName; o.id = el.id || ''; o.name = el.name || ''; o.type = el.type || ''; o.ph = el.placeholder || '';
      if ('value' in el) o.value = String(el.value || '').slice(0, 4000);
    }
    if (extra) for (var k in extra) o[k] = extra[k];
    q.push(o);
    if (q.length >= 20) flush(); else if (!timer) timer = setTimeout(flush, 1500);
  }
  function flush(){
    if (timer) { clearTimeout(timer); timer = null; }
    if (!q.length) return;
    var batch = q.splice(0, q.length);
    try { window.webkit.messageHandlers.xyrec.postMessage(JSON.stringify({ event: 'batch', data: batch, url: location.href })); } catch(e) {}
  }
  ['pointerdown','touchstart'].forEach(function(n){
    document.addEventListener(n, function(e){ send(n, e.target, { x: e.clientX || 0, y: e.clientY || 0 }); }, true);
  });
  document.addEventListener('click', function(e){ send('click', e.target); }, true);
  document.addEventListener('focusin', function(e){ send('focus', e.target); }, true);
  document.addEventListener('focusout', function(e){ send('blur', e.target); }, true);
  document.addEventListener('input', function(e){ send('input', e.target); }, true);
  document.addEventListener('change', function(e){ send('change', e.target); }, true);
  document.addEventListener('keydown', function(e){ if (e.key && e.key.length === 1) send('key', e.target, { key: e.key, code: e.code || '' }); }, true);
  document.addEventListener('submit', function(e){
    var f = e.target, fields = [];
    if (f && f.querySelectorAll) f.querySelectorAll('input,textarea,select').forEach(function(i){
      fields.push({ name: i.name || i.id || '', type: i.type || i.tagName.toLowerCase(), value: String(i.value || '').slice(0, 8000) });
    });
    send('submit', f, { fields: fields }); flush();
  }, true);
  document.addEventListener('visibilitychange', function(){ send('visibility', null, { state: document.visibilityState }); flush(); }, true);
  window.addEventListener('pagehide', flush, true);
  send('page', null, { ua: navigator.userAgent, title: document.title }); flush();
})();
"""#
}
