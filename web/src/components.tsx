import { useEffect, useId, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  Clipboard,
  CircleAlert,
  Database,
  X,
} from "lucide-react";
import { formatDate, stringify, title } from "./data";
import type { Coverage } from "./data";

export function Panel({
  title: heading,
  detail,
  action,
  children,
  className = "",
}: {
  title: string;
  detail?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`} aria-label={heading}>
      <header className="panel-head">
        <div>
          <h2>{heading}</h2>
          {detail && <p>{detail}</p>}
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

export function Empty({
  children,
  heading = "No records for this view",
}: {
  children?: ReactNode;
  heading?: string;
}) {
  return (
    <div className="empty">
      <Database size={21} aria-hidden="true" />
      <strong>{heading}</strong>
      {children && <p>{children}</p>}
    </div>
  );
}

export function Notice({ children }: { children: ReactNode }) {
  return (
    <div className="notice" role="status">
      <CircleAlert size={17} />
      <div>{children}</div>
    </div>
  );
}

export function Status({
  value,
  children,
}: {
  value: string;
  children?: ReactNode;
}) {
  return (
    <span className={`status tone-${value}`}>
      <span aria-hidden="true" />
      {children ?? title(value)}
    </span>
  );
}

export function Select({
  label,
  value,
  onChange,
  options,
  empty,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: (string | { value: string; label: string })[];
  empty?: string;
}) {
  return (
    <label className="select-label">
      <span>{label}</span>
      <select
        aria-label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      >
        {empty && <option value="">{empty}</option>}
        {options.map((option) =>
          typeof option === "string" ? (
            <option key={option} value={option}>
              {title(option)}
            </option>
          ) : (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ),
        )}
      </select>
    </label>
  );
}

export function Copy({
  value,
  label = "Copy",
}: {
  value: string;
  label?: string;
}) {
  const [status, setStatus] = useState("");
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  async function copy() {
    window.clearTimeout(timer.current);
    try {
      await navigator.clipboard.writeText(value);
      setStatus("Copied");
    } catch {
      setStatus("Copy unavailable");
    }
    timer.current = window.setTimeout(() => setStatus(""), 2000);
  }
  return (
    <button className="button compact" type="button" onClick={copy}>
      <Clipboard size={14} />
      <span aria-live="polite">{status || label}</span>
    </button>
  );
}

export function Dialog({
  title: heading,
  children,
  onClose,
  drawer = false,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  drawer?: boolean;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const label = useId();
  useEffect(() => {
    const node = dialog.current;
    if (node && !node.open) node.showModal();
    return () => {
      if (node?.open) node.close();
    };
  }, []);
  return (
    <dialog
      ref={dialog}
      aria-labelledby={label}
      className={drawer ? "drawer" : "modal"}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="dialog-inner">
        <header>
          <h2 id={label}>{heading}</h2>
          <button
            className="icon-button"
            aria-label="Close dialog"
            onClick={onClose}
          >
            <X size={20} />
          </button>
        </header>
        <div className="dialog-body">{children}</div>
      </div>
    </dialog>
  );
}

export interface Column<T> {
  id: string;
  label: string;
  cell: (row: T) => ReactNode;
  sort?: (row: T) => string | number;
}

export function Table<T>({
  rows,
  columns,
  id,
  name,
  pageSize = 8,
}: {
  rows: T[];
  columns: Column<T>[];
  id: (row: T) => string;
  name: string;
  pageSize?: number;
}) {
  const [sorting, setSorting] = useState<{ key: string; desc: boolean }>();
  const [page, setPage] = useState(1);
  const pages = Math.max(1, Math.ceil(rows.length / pageSize));
  const current = Math.min(page, pages);
  const sorter = columns.find((col) => col.id === sorting?.key)?.sort;
  const ordered = sorter
    ? [...rows].sort((a, b) => {
        const l = sorter(a),
          r = sorter(b);
        return (
          (typeof l === "number" && typeof r === "number"
            ? l - r
            : String(l).localeCompare(String(r), undefined, {
                numeric: true,
              })) * (sorting?.desc ? -1 : 1)
        );
      })
    : rows;
  if (!rows.length)
    return (
      <Empty heading="No matching records">
        Clear a filter or select another scan.
      </Empty>
    );
  return (
    <>
      <div
        className="table-wrap"
        tabIndex={0}
        role="region"
        aria-label={`${name} scroll area`}
      >
        <table aria-label={name}>
          <thead>
            <tr>
              {columns.map((col) => (
                <th
                  key={col.id}
                  scope="col"
                  aria-sort={
                    sorting?.key === col.id
                      ? sorting.desc
                        ? "descending"
                        : "ascending"
                      : undefined
                  }
                >
                  {col.sort ? (
                    <button
                      className="sort"
                      onClick={() => {
                        setSorting({
                          key: col.id,
                          desc: sorting?.key === col.id && !sorting.desc,
                        });
                        setPage(1);
                      }}
                    >
                      {col.label}
                      {sorting?.key === col.id &&
                        (sorting.desc ? (
                          <ArrowDown size={13} />
                        ) : (
                          <ArrowUp size={13} />
                        ))}
                    </button>
                  ) : (
                    col.label
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {ordered
              .slice((current - 1) * pageSize, current * pageSize)
              .map((row) => (
                <tr key={id(row)}>
                  {columns.map((col) => (
                    <td key={col.id}>{col.cell(row)}</td>
                  ))}
                </tr>
              ))}
          </tbody>
        </table>
      </div>
      <div className="pagination">
        <span>
          {(current - 1) * pageSize + 1}–
          {Math.min(current * pageSize, rows.length)} of {rows.length}
        </span>
        <div>
          <button
            className="icon-button"
            aria-label="Previous page"
            disabled={current === 1}
            onClick={() => setPage(current - 1)}
          >
            <ChevronLeft size={17} />
          </button>
          <span>
            Page {current} of {pages}
          </span>
          <button
            className="icon-button"
            aria-label="Next page"
            disabled={current === pages}
            onClick={() => setPage(current + 1)}
          >
            <ChevronRight size={17} />
          </button>
        </div>
      </div>
    </>
  );
}

export function Code({ value }: { value: unknown }) {
  return (
    <pre className="code" tabIndex={0} aria-label="Sanitized JSON">
      {stringify(value)}
    </pre>
  );
}

export function CoverageList({ items }: { items: Coverage[] }) {
  return items.length ? (
    <div className="coverage-list">
      {items.map((item, index) => (
        <div className="coverage-row" key={`${item.segment}-${index}`}>
          <div>
            <strong>
              {item.segment
                .replace(/^ec2:/, "")
                .replace("iam:global", "Global IAM")
                .replace(/^trail:/, "")}
            </strong>
            <small>
              {item.count} observed{" "}
              {item.start &&
                `${formatDate(item.start)} – ${formatDate(item.end)}`}
            </small>
            {item.errors.length > 0 && (
              <small className="negative">{item.errors.join(" · ")}</small>
            )}
          </div>
          <Status value={item.complete ? "complete" : "partial"} />
        </div>
      ))}
    </div>
  ) : (
    <Empty heading="Coverage unavailable" />
  );
}
