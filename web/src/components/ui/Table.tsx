import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { CaretUp, CaretDown, CaretLeft, CaretRight } from '@phosphor-icons/react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { shouldIgnoreRowClick } from '@/lib/rowClick'
import { Button } from './Button'

export interface Column<T> {
  key: string
  header: ReactNode
  /** Raw value used for sorting. */
  accessor?: (row: T) => string | number | null | undefined
  /** Custom cell renderer. */
  cell?: (row: T, index: number) => ReactNode
  sortable?: boolean
  align?: 'left' | 'right' | 'center'
  width?: string
  /**
   * Keep the value on one line. Use it for short, single-line content —
   * counters, one-line timestamps, switches, action buttons — so a narrow
   * column widens to fit instead of stacking characters vertically.
   */
  nowrap?: boolean
  className?: string
}

export type TableSort = { key: string; dir: 'asc' | 'desc' } | null

export interface TableProps<T> {
  columns: Column<T>[]
  data: T[]
  rowKey: (row: T, index: number) => string
  loading?: boolean
  empty?: ReactNode
  onRowClick?: (row: T) => void
  /** Client-side pagination. Set to 0/undefined to disable. */
  pageSize?: number
  /** The server sorts the entire set before slicing the requested page. */
  serverSort?: { value: TableSort; onChange: (next: TableSort) => void }
  className?: string
  dense?: boolean
  /**
   * Accessible name of the horizontally scrollable region. Callers should
   * pass a page-specific one (e.g. "Security events table"); the default is
   * a generic "scrollable table" label (UX-08).
   */
  scrollLabel?: string
}

const alignClass = {
  left: 'text-left',
  right: 'text-right',
  center: 'text-center',
} as const

export function Table<T>({
  columns,
  data,
  rowKey,
  loading = false,
  empty,
  onRowClick,
  pageSize = 0,
  serverSort,
  className,
  dense = false,
  scrollLabel,
}: TableProps<T>) {
  const { t } = useTranslation()
  const [localSort, setSort] = useState<TableSort>(null)
  const sort = serverSort ? serverSort.value : localSort
  const remote = !!serverSort
  const [page, setPage] = useState(0)

  // Mobile horizontal-scroll hint (UX-08): a table that overflows shows a
  // right-edge fade until the last column is reached, so a narrow viewport
  // does not look like a table that simply ends at the fold.
  const scrollRef = useRef<HTMLDivElement>(null)
  const [overflowRight, setOverflowRight] = useState(false)
  const updateOverflow = useCallback(() => {
    const el = scrollRef.current
    if (!el) return
    setOverflowRight(el.scrollWidth - el.clientWidth - el.scrollLeft > 2)
  }, [])

  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    updateOverflow()
    if (typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(updateOverflow)
    observer.observe(el)
    return () => observer.disconnect()
  }, [updateOverflow, data.length, columns.length])

  const sorted = useMemo(() => {
    if (remote || !sort) return data
    const col = columns.find((c) => c.key === sort.key)
    if (!col?.accessor) return data
    const copy = [...data]
    copy.sort((a, b) => {
      const av = col.accessor?.(a)
      const bv = col.accessor?.(b)
      if (av == null && bv == null) return 0
      if (av == null) return 1
      if (bv == null) return -1
      if (typeof av === 'number' && typeof bv === 'number') {
        return sort.dir === 'asc' ? av - bv : bv - av
      }
      const as = String(av)
      const bs = String(bv)
      return sort.dir === 'asc' ? as.localeCompare(bs) : bs.localeCompare(as)
    })
    return copy
  }, [data, sort, columns, remote])

  const pageCount = pageSize > 0 ? Math.max(1, Math.ceil(sorted.length / pageSize)) : 1
  const safePage = Math.min(page, pageCount - 1)
  const pageData =
    pageSize > 0 ? sorted.slice(safePage * pageSize, safePage * pageSize + pageSize) : sorted

  const toggleSort = (col: Column<T>) => {
    if (!col.sortable) return
    const next: TableSort = sort?.key !== col.key
      ? { key: col.key, dir: 'asc' }
      : sort.dir === 'asc' ? { key: col.key, dir: 'desc' } : null
    if (serverSort) serverSort.onChange(next)
    else setSort(next)
    setPage(0)
  }

  const cellPad = dense ? 'px-3 py-2' : 'px-4 py-3'

  return (
    <div className={cn('w-full', className)}>
      <div className="relative">
        <div
          ref={scrollRef}
          role="region"
          aria-label={scrollLabel ?? t('mobile.scrollableTable')}
          onScroll={updateOverflow}
          className="overflow-x-auto rounded-lg border border-line"
          tabIndex={0}
        >
          <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="bg-recessed">
              {columns.map((col) => {
                const active = sort?.key === col.key
                return (
                  <th
                    key={col.key}
                    style={col.width ? { width: col.width } : undefined}
                    scope="col"
                    className={cn(
                      cellPad,
                      // Headers never wrap: a Chinese header has a line break
                      // between every character, so the column could otherwise
                      // shrink to a single glyph and read vertically.
                      'border-b border-line text-xs font-semibold tracking-wide whitespace-nowrap text-fg-subtle uppercase',
                      alignClass[col.align ?? 'left'],
                      col.sortable && 'cursor-pointer select-none hover:text-fg',
                    )}
                    aria-sort={active ? (sort?.dir === 'asc' ? 'ascending' : 'descending') : undefined}
                    tabIndex={col.sortable ? 0 : undefined}
                    onKeyDown={col.sortable ? (event) => {
                      if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault()
                        toggleSort(col)
                      }
                    } : undefined}
                    onClick={() => toggleSort(col)}
                  >
                    <span
                      className={cn(
                        'inline-flex items-center gap-1',
                        col.align === 'right' && 'flex-row-reverse',
                      )}
                    >
                      {col.header}
                      {col.sortable && (
                        <span className="inline-flex flex-col leading-none">
                          <CaretUp
                            weight="bold"
                            className={cn(
                              'h-2.5 w-2.5 -mb-0.5',
                              active && sort?.dir === 'asc' ? 'text-brand' : 'text-fg-subtle/40',
                            )}
                          />
                          <CaretDown
                            weight="bold"
                            className={cn(
                              'h-2.5 w-2.5',
                              active && sort?.dir === 'desc' ? 'text-brand' : 'text-fg-subtle/40',
                            )}
                          />
                        </span>
                      )}
                    </span>
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={columns.length} className={cn(cellPad, 'text-center')}>
                  <div className="flex items-center justify-center gap-2 py-8 text-fg-subtle">
                    <span className="h-4 w-4 animate-spin-slow rounded-full border-2 border-current border-t-transparent" />
                    <span className="text-sm">{t('common.loading')}</span>
                  </div>
                </td>
              </tr>
            ) : pageData.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className={cellPad}>
                  {empty ?? (
                    <div className="py-10 text-center text-sm text-fg-subtle">{t('common.noData')}</div>
                  )}
                </td>
              </tr>
            ) : (
              pageData.map((row, i) => (
                <tr
                  key={rowKey(row, i)}
                  onClick={
                    onRowClick
                      ? (event) => {
                          // A delete/edit/switch button inside the row owns its
                          // own click: bubbling into the row used to navigate
                          // away and unmount the confirmation dialog.
                          if (shouldIgnoreRowClick(event.target)) return
                          onRowClick(row)
                        }
                      : undefined
                  }
                  // A clickable row is a control, so it has to be reachable and
                  // operable from the keyboard too (Enter/Space), not only with
                  // a mouse. `shouldIgnoreRowClick` keeps a focused button
                  // inside the row owning its own activation.
                  tabIndex={onRowClick ? 0 : undefined}
                  onKeyDown={
                    onRowClick
                      ? (event) => {
                          if (event.key !== 'Enter' && event.key !== ' ') return
                          if (shouldIgnoreRowClick(event.target)) return
                          event.preventDefault()
                          onRowClick(row)
                        }
                      : undefined
                  }
                  className={cn(
                    'border-b border-line last:border-0 transition-colors',
                    onRowClick &&
                      'cursor-pointer hover:bg-recessed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-brand/60',
                  )}
                >
                  {columns.map((col) => (
                    <td
                      key={col.key}
                      className={cn(
                        cellPad,
                        'text-fg align-middle',
                        col.nowrap && 'whitespace-nowrap',
                        alignClass[col.align ?? 'left'],
                        col.className,
                      )}
                    >
                      {col.cell
                        ? col.cell(row, i)
                        : col.accessor
                          ? String(col.accessor(row) ?? '')
                          : null}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
          </table>
        </div>
        {overflowRight && (
          <div
            aria-hidden
            className="pointer-events-none absolute inset-y-0 right-0 w-8 rounded-r-lg bg-gradient-to-l from-elevated/95 to-transparent"
          />
        )}
      </div>

      {pageSize > 0 && sorted.length > 0 && (
        <div className="mt-3 flex items-center justify-between text-[13px] text-fg-subtle">
          <span>
            {t('pagination.showing', {
              from: safePage * pageSize + 1,
              to: Math.min(sorted.length, (safePage + 1) * pageSize),
              total: sorted.length,
            })}
          </span>
          <div className="flex items-center gap-1">
            <Button
              size="icon"
              variant="ghost"
              aria-label={t('pagination.previous')}
              className="pw-touch-target"
              disabled={safePage === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              icon={<CaretLeft weight="bold" className="h-4 w-4" />}
            />
            <span className="px-2 tabular-nums">
              {safePage + 1} / {pageCount}
            </span>
            <Button
              size="icon"
              variant="ghost"
              aria-label={t('pagination.next')}
              className="pw-touch-target"
              disabled={safePage >= pageCount - 1}
              onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}
              icon={<CaretRight weight="bold" className="h-4 w-4" />}
            />
          </div>
        </div>
      )}
    </div>
  )
}
