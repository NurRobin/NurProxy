import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Search } from 'lucide-react';
import { Input } from './Field';
import { cn } from '../lib/cn';

export interface MultiSelectItem {
  id: string;
  label: string;
  meta?: string;
}

interface Props {
  items: MultiSelectItem[];
  selected: Set<string>;
  onChange: (next: Set<string>) => void;
  /** Show the search box once there are more than this many items. */
  searchThreshold?: number;
  /**
   * Up to this many items render as a plain checkbox list: no box, no counter
   * and no select-all, which only add noise for one or two choices.
   */
  compactThreshold?: number;
  maxHeightClass?: string;
  emptyHint?: string;
}

/**
 * A checkbox multi-select with a search box (past a threshold) and a
 * select-all/deselect-all toggle that operates on the currently filtered set.
 * Used wherever zones are picked (setup, adopt, add-provider).
 */
export default function MultiSelect({
  items,
  selected,
  onChange,
  searchThreshold = 6,
  compactThreshold = 4,
  maxHeightClass = 'max-h-52',
  emptyHint,
}: Props) {
  const { t } = useTranslation();
  const [query, setQuery] = useState('');
  const q = query.trim().toLowerCase();
  const filtered = q
    ? items.filter((i) => i.label.toLowerCase().includes(q) || i.meta?.toLowerCase().includes(q))
    : items;

  const allFilteredSelected = filtered.length > 0 && filtered.every((i) => selected.has(i.id));

  function toggle(id: string) {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id); else next.add(id);
    onChange(next);
  }

  function toggleAllFiltered() {
    const next = new Set(selected);
    if (allFilteredSelected) filtered.forEach((i) => next.delete(i.id));
    else filtered.forEach((i) => next.add(i.id));
    onChange(next);
  }

  const showSearch = items.length > searchThreshold;
  const compact = items.length > 0 && items.length <= compactThreshold;

  const row = (item: MultiSelectItem) => {
    const on = selected.has(item.id);
    return (
      <label
        key={item.id}
        className={cn(
          'flex min-h-9 cursor-pointer items-center gap-3 rounded-md transition-colors',
          compact ? 'py-1' : 'px-3 py-2',
          !compact && (on ? 'bg-accent-soft ring-1 ring-inset ring-accent/40' : 'hover:bg-surface-3'),
        )}
      >
        <input type="checkbox" checked={on} onChange={() => toggle(item.id)} className="h-4 w-4 flex-shrink-0" />
        <span className="min-w-0 truncate text-sm font-medium text-fg">{item.label}</span>
        {item.meta && <span className="ml-auto flex-shrink-0 font-mono text-xs text-fg-muted">{item.meta}</span>}
      </label>
    );
  };

  if (compact) {
    return <div className="space-y-0.5">{items.map(row)}</div>;
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-fg-muted">
          {t('multiSelect.selectedOf', { selected: selected.size, total: items.length })}
        </span>
        {filtered.length > 0 && (
          <button
            type="button"
            onClick={toggleAllFiltered}
            className="-my-1 rounded px-1 py-1 text-xs font-medium text-accent hover:underline focus-visible:outline-2 focus-visible:outline-accent"
          >
            {allFilteredSelected ? t('multiSelect.deselectAll') : t('multiSelect.selectAll')}{q && t('multiSelect.matching')}
          </button>
        )}
      </div>

      {showSearch && (
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted" aria-hidden="true" />
          <Input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('multiSelect.search', { count: items.length })}
            aria-label={t('multiSelect.search', { count: items.length })}
            className="pl-9"
          />
        </div>
      )}

      <div className={`${maxHeightClass} space-y-1 overflow-y-auto rounded-lg border border-border bg-surface-2 p-1.5`}>
        {filtered.length === 0 ? (
          <p className="px-3 py-2 text-sm text-fg-muted">{q ? t('multiSelect.noMatches') : (emptyHint ?? t('multiSelect.empty'))}</p>
        ) : (
          filtered.map(row)
        )}
      </div>
    </div>
  );
}
