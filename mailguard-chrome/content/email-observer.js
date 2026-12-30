/**
 * MailGuardObserver - detects when the user opens / switches an email in
 * the webmail single-page app.
 *
 * Webmail apps never reload the page, so we combine a debounced MutationObserver
 * with hashchange/popstate. The callback is deliberately cheap (selector
 * queries only); heavy extraction happens in gmail-detector.js and only when
 * the open message actually changed.
 */
(function (root) {
  'use strict';

  function create({ onChange, debounceMs = 150 }) {
    let timer = null;
    let observer = null;
    let running = false;

    const schedule = () => {
      if (!running) return;
      clearTimeout(timer);
      timer = setTimeout(() => {
        try { onChange(); } catch { /* never break the mail page */ }
      }, debounceMs);
    };

    const onNav = () => schedule();

    return {
      start() {
        if (running) return;
        running = true;
        observer = new MutationObserver(schedule);
        observer.observe(document.body, { childList: true, subtree: true });
        root.addEventListener('hashchange', onNav);
        root.addEventListener('popstate', onNav);
        schedule();
      },
      stop() {
        running = false;
        clearTimeout(timer);
        if (observer) observer.disconnect();
        root.removeEventListener('hashchange', onNav);
        root.removeEventListener('popstate', onNav);
      },
      poke: schedule,
    };
  }

  root.MailGuardObserver = Object.freeze({ create });
})(globalThis);
