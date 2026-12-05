/**
 * Custom Fluent Design System 2 Dropdown Select Component
 * Replaces native browser <select> with accessible, themed, searchable custom popovers.
 */
import { iconSvg } from './icons.js';

let activeClose = null;

export function closeAllDropdowns() {
  if (activeClose) {
    const fn = activeClose;
    activeClose = null;
    fn();
  }
}

export function createFluentSelect({
  options = [],
  value = '',
  placeholder = '请选择',
  disabled = false,
  searchable = false,
  fullWidth = false,
  ariaLabel = '下拉选择',
  onChange = null,
} = {}) {
  let currentValue = String(value ?? '');
  let isDisabled = Boolean(disabled);
  let isOpen = false;
  let menuEl = null;

  const wrapper = document.createElement('div');
  wrapper.className = 'fluent-dropdown' + (fullWidth ? ' full-width' : '');

  const trigger = document.createElement('button');
  trigger.type = 'button';
  trigger.className = 'fluent-dropdown-trigger';
  trigger.setAttribute('aria-haspopup', 'listbox');
  trigger.setAttribute('aria-expanded', 'false');
  trigger.setAttribute('aria-label', ariaLabel);
  trigger.disabled = isDisabled;

  const labelSpan = document.createElement('span');
  labelSpan.className = 'fluent-dropdown-label';

  const caretSpan = document.createElement('span');
  caretSpan.className = 'fluent-dropdown-caret';
  caretSpan.innerHTML = iconSvg('chevron_down');

  trigger.appendChild(labelSpan);
  trigger.appendChild(caretSpan);
  wrapper.appendChild(trigger);

  function syncLabel() {
    const found = options.find(o => String(o.value) === currentValue);
    labelSpan.textContent = found ? found.label : placeholder;
    labelSpan.classList.toggle('placeholder', !found);
  }
  syncLabel();

  function close() {
    if (!isOpen) return;
    isOpen = false;
    wrapper.classList.remove('open');
    trigger.setAttribute('aria-expanded', 'false');
    if (menuEl) {
      menuEl.remove();
      menuEl = null;
    }
    document.removeEventListener('mousedown', onOutsideClick, true);
    document.removeEventListener('keydown', onKeyDown, true);
    window.removeEventListener('resize', close);
    if (activeClose === close) activeClose = null;
  }

  function onOutsideClick(e) {
    if (wrapper.contains(e.target) || (menuEl && menuEl.contains(e.target))) return;
    close();
  }

  function onKeyDown(e) {
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
      trigger.focus();
    }
  }

  function selectValue(val, fireChange = true) {
    const next = String(val);
    const changed = next !== currentValue;
    currentValue = next;
    syncLabel();
    close();
    if (fireChange && changed && typeof onChange === 'function') {
      onChange(currentValue);
    }
  }

  function open() {
    if (isDisabled) return;
    if (isOpen) {
      close();
      return;
    }
    closeAllDropdowns();
    isOpen = true;
    activeClose = close;
    wrapper.classList.add('open');
    trigger.setAttribute('aria-expanded', 'true');

    menuEl = document.createElement('div');
    menuEl.className = 'fluent-dropdown-menu';
    menuEl.setAttribute('role', 'listbox');

    let searchInput = null;
    if (searchable && options.length > 8) {
      const searchWrap = document.createElement('div');
      searchWrap.className = 'fluent-dropdown-search';
      searchInput = document.createElement('input');
      searchInput.type = 'search';
      searchInput.className = 'fluent-input';
      searchInput.placeholder = '筛选...';
      searchWrap.appendChild(searchInput);
      menuEl.appendChild(searchWrap);
    }

    const listEl = document.createElement('div');
    listEl.className = 'fluent-dropdown-list';
    menuEl.appendChild(listEl);

    function renderItems(filter = '') {
      listEl.innerHTML = '';
      const q = filter.trim().toLowerCase();
      const filtered = q
        ? options.filter(o => o.label.toLowerCase().includes(q) || String(o.value).toLowerCase().includes(q))
        : options;

      if (filtered.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'fluent-dropdown-empty';
        empty.textContent = '无匹配项';
        listEl.appendChild(empty);
        return;
      }

      for (const opt of filtered) {
        const isSel = String(opt.value) === currentValue;
        const item = document.createElement('button');
        item.type = 'button';
        item.className = 'fluent-dropdown-option' + (isSel ? ' selected' : '');
        item.setAttribute('role', 'option');
        item.setAttribute('aria-selected', isSel ? 'true' : 'false');

        const text = document.createElement('span');
        text.className = 'fluent-dropdown-option-text';
        text.textContent = opt.label;
        item.appendChild(text);

        if (isSel) {
          const chk = document.createElement('span');
          chk.className = 'fluent-dropdown-check';
          chk.innerHTML = iconSvg('check');
          item.appendChild(chk);
        }

        item.addEventListener('click', (e) => {
          e.stopPropagation();
          selectValue(opt.value, true);
          trigger.focus();
        });
        listEl.appendChild(item);
      }
    }

    renderItems();
    if (searchInput) {
      searchInput.addEventListener('input', () => renderItems(searchInput.value));
    }

    document.body.appendChild(menuEl);

    // Position cleanly inside viewport
    const rect = trigger.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const menuWidth = Math.min(vw - 20, Math.max(rect.width, 168));
    menuEl.style.width = `${menuWidth}px`;

    const menuHeight = Math.min(280, menuEl.scrollHeight + 4);
    let left = rect.left;
    if (left + menuWidth > vw - 10) left = Math.max(10, vw - menuWidth - 10);

    const spaceBelow = vh - rect.bottom - 12;
    const spaceAbove = rect.top - 12;
    let top;
    if (spaceBelow >= menuHeight || spaceBelow >= spaceAbove) {
      top = rect.bottom + 4;
      menuEl.style.maxHeight = `${Math.max(120, Math.min(280, spaceBelow))}px`;
    } else {
      const clampedH = Math.max(120, Math.min(280, spaceAbove));
      menuEl.style.maxHeight = `${clampedH}px`;
      top = Math.max(10, rect.top - Math.min(menuHeight, clampedH) - 4);
    }
    menuEl.style.left = `${left}px`;
    menuEl.style.top = `${top}px`;

    // Scroll active item into view
    const selEl = listEl.querySelector('.selected');
    if (selEl) selEl.scrollIntoView({ block: 'nearest' });
    if (searchInput) searchInput.focus();

    document.addEventListener('mousedown', onOutsideClick, true);
    document.addEventListener('keydown', onKeyDown, true);
    window.addEventListener('resize', close);
  }

  trigger.addEventListener('click', (e) => {
    e.stopPropagation();
    open();
  });

  return {
    el: wrapper,
    getValue: () => currentValue,
    setValue: (val) => {
      currentValue = String(val ?? '');
      syncLabel();
    },
    setDisabled: (flag) => {
      isDisabled = Boolean(flag);
      trigger.disabled = isDisabled;
      if (isDisabled) close();
    },
  };
}
