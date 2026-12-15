(function () {
  var root = document.documentElement;
  var toggle = document.getElementById("theme-toggle");
  if (toggle) {
    var mq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    var prefersDark = function () {
      return mq ? mq.matches : false;
    };
    var saved = root.getAttribute("data-theme");
    if (saved === "light" || saved === "dark") {
      toggle.checked = (saved === "dark") !== prefersDark();
    }
    toggle.addEventListener("change", function () {
      var cur = root.getAttribute("data-theme") || (prefersDark() ? "dark" : "light");
      var next = cur === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      toggle.checked = (next === "dark") !== prefersDark();
      try {
        localStorage.setItem("theme", next);
      } catch (e) {
        // Storage disabled in private context.
      }
    });
  }

  var buttons = document.querySelectorAll(".copy-btn");
  for (var i = 0; i < buttons.length; i++) {
    buttons[i].addEventListener("click", function (ev) {
      var btn = ev.currentTarget;
      var blk = btn.closest(".command-block");
      if (!blk || !navigator.clipboard || !navigator.clipboard.writeText) {
        return;
      }
      var codeEl = blk.querySelector("code");
      if (!codeEl) {
        return;
      }
      var raw = codeEl.textContent || "";
      var cmd = raw.replace(/^\$ /gm, "").trim();
      var sr = btn.querySelector(".sr-only");
      var prevLabel = sr ? sr.textContent : "";
      navigator.clipboard.writeText(cmd).then(function () {
        btn.classList.add("is-copied");
        if (sr) {
          sr.textContent = "Copied";
        }
        window.setTimeout(function () {
          btn.classList.remove("is-copied");
          if (sr) {
            sr.textContent = prevLabel;
          }
        }, 1500);
      }, function () {});
    });
  }

  var tocLinks = document.querySelectorAll('.docs-toc a[href^="#"]');
  if (tocLinks.length > 0 && "IntersectionObserver" in window) {
    var byId = {};
    var targets = [];
    for (var j = 0; j < tocLinks.length; j++) {
      var href = tocLinks[j].getAttribute("href");
      if (!href) {
        continue;
      }
      var el = document.getElementById(href.slice(1));
      if (el) {
        byId[el.id] = tocLinks[j];
        targets.push(el);
      }
    }
    var setActive = function (id) {
      for (var k = 0; k < tocLinks.length; k++) {
        tocLinks[k].classList.remove("toc-active");
        tocLinks[k].removeAttribute("aria-current");
      }
      var active = byId[id];
      if (active) {
        active.classList.add("toc-active");
        active.setAttribute("aria-current", "location");
      }
    };
    var observer = new IntersectionObserver(function (entries) {
      for (var m = 0; m < entries.length; m++) {
        if (entries[m].isIntersecting) {
          setActive(entries[m].target.id);
          break;
        }
      }
    }, { rootMargin: "0px 0px -75% 0px", threshold: 0 });
    for (var n = 0; n < targets.length; n++) {
      observer.observe(targets[n]);
    }
  }
})();
