"use strict";

// Pure-SVG chart builders using safe DOM node APIs only (zero unsafe HTML sinks or inline style attributes).
(function initCharts(root) {
  var SVG_NS = "http://www.w3.org/2000/svg";

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function svgEl(tag, attrs, text) {
    var el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i++) {
        el.setAttribute(keys[i], String(attrs[keys[i]]));
      }
    }
    if (text !== undefined && text !== null) {
      el.textContent = String(text);
    }
    return el;
  }

  function renderHorizontalBarChart(container, rows, options) {
    if (!container) return;
    clearNode(container);

    var opts = options || {};
    if (!rows || rows.length === 0) {
      var empty = document.createElement("p");
      empty.className = "card-subtitle";
      empty.textContent = "No entity counts recorded for this window.";
      container.appendChild(empty);
      return;
    }

    var sorted = rows.slice().sort(function (a, b) { return (b.count || 0) - (a.count || 0); });
    var maxVal = Math.max(1, sorted[0].count || 1);

    var width = 560;
    var rowHeight = 34;
    var padTop = 8;
    var padBottom = 8;
    var labelX = 4;
    var barX = 165;
    var valuePad = 76;
    var barMaxW = width - barX - valuePad;
    var height = padTop + sorted.length * rowHeight + padBottom;

    var svg = svgEl("svg", {
      class: "svg-chart",
      viewBox: "0 0 " + width + " " + height,
      role: "img",
      "aria-label": opts.ariaLabel || "Entity breakdown chart"
    });

    for (var i = 0; i < sorted.length; i++) {
      var item = sorted[i];
      var y = padTop + i * rowHeight;
      var ratio = Math.max(0, Math.min(1, (item.count || 0) / maxVal));
      var barW = Math.max(4, Math.round(ratio * barMaxW));

      var barClass = opts.barClass || (item.tier === "tier2" ? "chart-bar-tier2" : "chart-bar-tier1");
      var subText = item.tier ? (item.tier === "tier2" ? "Tier 2 NER" : "Tier 1 Det.") : (opts.sublabel || "Shadow");

      svg.appendChild(svgEl("text", { x: labelX, y: y + 13, class: "chart-label" }, item.label || item.entity_type));
      svg.appendChild(svgEl("text", { x: labelX, y: y + 26, class: "chart-sublabel" }, subText));
      svg.appendChild(svgEl("rect", {
        x: barX,
        y: y + 6,
        width: barMaxW,
        height: 16,
        rx: 4,
        class: "chart-track"
      }));
      svg.appendChild(svgEl("rect", {
        x: barX,
        y: y + 6,
        width: barW,
        height: 16,
        rx: 4,
        class: barClass
      }));
      svg.appendChild(svgEl("text", {
        x: width - 4,
        y: y + 18,
        "text-anchor": "end",
        class: "chart-value"
      }, Number(item.count || 0).toLocaleString()));
    }

    container.appendChild(svg);
  }

  root.AdminCharts = {
    renderHorizontalBarChart: renderHorizontalBarChart
  };
})(window);
