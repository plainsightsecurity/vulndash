/*
 * UK date fields (dd/mm/yyyy).
 *
 * A native <input type="date"> shows its value in the *browser's* locale,
 * not the page's - so on a browser set to English (US) every date field in
 * the app reads mm/dd/yyyy, and there's no attribute or CSS that changes
 * that. This swaps each date field, on load, for a text box that shows and
 * accepts dd/mm/yyyy, with a calendar button that still opens the native
 * picker.
 *
 * The original date input stays in the form (visually hidden) and carries
 * the submitted value, still ISO YYYY-MM-DD, so no server-side code changes.
 * Without JavaScript the plain native field is left as it was.
 *
 * Typing: d/m/yyyy, dd/mm/yyyy, with "/", "-", "." or spaces as separators.
 * An incomplete or impossible date (31/02/2026) blocks the form submitting
 * with a "dd/mm/yyyy" message; an empty box clears the date.
 */
(function () {
    'use strict';

    var SVG_NS = 'http://www.w3.org/2000/svg';
    var INVALID_MSG = 'Enter a date as dd/mm/yyyy, e.g. 07/12/2026';

    function pad(n) {
        return (n < 10 ? '0' : '') + n;
    }

    // "2026-12-07" -> "07/12/2026"; anything else -> ''.
    function isoToUk(iso) {
        var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso || '');
        return m ? m[3] + '/' + m[2] + '/' + m[1] : '';
    }

    // "7/12/2026" -> "2026-12-07"; '' for empty input; null if not a real date.
    function ukToIso(text) {
        var t = (text || '').trim();
        if (t === '') {
            return '';
        }
        var m = /^(\d{1,2})[\/\-. ]+(\d{1,2})[\/\-. ]+(\d{4})$/.exec(t);
        if (!m) {
            return null;
        }
        var d = parseInt(m[1], 10), mo = parseInt(m[2], 10), y = parseInt(m[3], 10);
        if (y < 1000 || mo < 1 || mo > 12 || d < 1) {
            return null;
        }
        // Day 0 of the next month is the last day of this one.
        var last = new Date(Date.UTC(y, mo, 0)).getUTCDate();
        if (d > last) {
            return null;
        }
        return y + '-' + pad(mo) + '-' + pad(d);
    }

    function calendarIcon() {
        var svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('viewBox', '0 0 16 16');
        svg.setAttribute('width', '14');
        svg.setAttribute('height', '14');
        svg.setAttribute('aria-hidden', 'true');
        svg.setAttribute('focusable', 'false');
        var parts = [
            ['rect', { x: '2', y: '3', width: '12', height: '11', rx: '1.5' }],
            ['path', { d: 'M2 6.5h12M5 1.5v3M11 1.5v3' }]
        ];
        parts.forEach(function (p) {
            var el = document.createElementNS(SVG_NS, p[0]);
            Object.keys(p[1]).forEach(function (k) { el.setAttribute(k, p[1][k]); });
            el.setAttribute('fill', 'none');
            el.setAttribute('stroke', 'currentColor');
            el.setAttribute('stroke-width', '1.4');
            el.setAttribute('stroke-linecap', 'round');
            svg.appendChild(el);
        });
        return svg;
    }

    function enhance(native) {
        if (native.dataset.ukDate === '1') {
            return;
        }
        native.dataset.ukDate = '1';

        var wrap = document.createElement('span');
        wrap.className = 'uk-date';

        var text = document.createElement('input');
        text.type = 'text';
        text.className = 'uk-date-text';
        text.inputMode = 'numeric';
        text.autocomplete = 'off';
        text.spellcheck = false;
        text.maxLength = 10;
        text.size = 10;
        text.placeholder = 'dd/mm/yyyy';
        text.value = isoToUk(native.value);
        text.required = native.required;
        text.disabled = native.disabled;
        // The label (aria-label or a wrapping <label>) now has to describe
        // the box people actually type into.
        // An explicit aria-label stops the calendar button's own label
        // (it sits inside any wrapping <label>) being read as part of it.
        var label = native.getAttribute('aria-label');
        if (!label && native.labels && native.labels.length) {
            label = native.labels[0].textContent.replace(/\s+/g, ' ').trim();
        }
        if (label) {
            text.setAttribute('aria-label', label);
        }
        if (native.id) {
            text.id = native.id;
            native.removeAttribute('id');
        }

        native.parentNode.insertBefore(wrap, native);
        wrap.appendChild(text);
        wrap.appendChild(native);
        native.classList.add('uk-date-native');
        native.tabIndex = -1;
        native.setAttribute('aria-hidden', 'true');
        // The text box does the validating; a hidden native field that's
        // invalid would block submission with nowhere visible to say why.
        native.required = false;

        function sync() {
            var iso = ukToIso(text.value);
            if (iso === null) {
                text.setCustomValidity(INVALID_MSG);
                return false;
            }
            text.setCustomValidity('');
            native.value = iso;
            return true;
        }

        text.addEventListener('input', sync);
        text.addEventListener('blur', function () {
            // Tidy "7/12/2026" into "07/12/2026" once they've finished.
            if (sync() && native.value) {
                text.value = isoToUk(native.value);
            }
        });
        native.addEventListener('change', function () {
            text.value = isoToUk(native.value);
            text.setCustomValidity('');
        });
        // Resetting the form restores the native default; follow it.
        if (native.form) {
            native.form.addEventListener('reset', function () {
                setTimeout(function () {
                    text.value = isoToUk(native.value);
                    text.setCustomValidity('');
                }, 0);
            });
        }

        // Calendar button - only where the browser can open the native
        // picker on demand (all current Chrome/Edge/Firefox/Safari).
        if (typeof native.showPicker === 'function') {
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'uk-date-btn';
            btn.disabled = native.disabled;
            btn.setAttribute('aria-label', 'Choose date from calendar');
            btn.title = 'Choose date';
            btn.appendChild(calendarIcon());
            btn.addEventListener('click', function () {
                // Start the picker on what's typed, if it's a valid date.
                sync();
                try {
                    native.showPicker();
                } catch (e) {
                    text.focus();
                }
            });
            wrap.appendChild(btn);
            wrap.classList.add('uk-date-has-btn');
        }
    }

    function init(root) {
        var fields = (root || document).querySelectorAll('input[type="date"]');
        for (var i = 0; i < fields.length; i++) {
            enhance(fields[i]);
        }
    }

    window.VulnDashUkDate = { init: init, isoToUk: isoToUk, ukToIso: ukToIso };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () { init(); });
    } else {
        init();
    }
})();
