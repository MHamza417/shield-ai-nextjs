"use client";
import {
  createContext,
  useContext,
  useId,
  useState,
  useEffect,
  type FormEvent,
  type ReactNode,
} from "react";
import { Field, label } from "./types";
export const Actions = createContext<{
  submit: (data: FormData, path?: string) => Promise<void>;
}>({ submit: async () => {} });
export function Input({ field }: { field: Field }) {
  const id = useId();
  const f = field;
  const shared = {
    id,
    name: f.name,
    required: f.required,
    maxLength: f.maxLength,
    "aria-invalid": f.errors?.length ? true : undefined,
  };
  if (f.optionsUrl) return <AsyncChoice field={f} />;
  return (
    <div className={`field ${f.type === "checkbox" ? "check-field" : ""}`}>
      {f.type !== "checkbox" && (
        <label htmlFor={id}>
          {f.label || label(f.name)}
          {f.required ? " *" : ""}
        </label>
      )}
      {f.type === "select" ? (
        <select
          {...shared}
          multiple={f.multiple}
          defaultValue={f.value ?? (f.multiple ? [] : "")}
        >
          {f.options?.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      ) : f.type === "textarea" ? (
        <textarea {...shared} defaultValue={f.value ?? ""} rows={4} />
      ) : f.type === "checkbox" ? (
        <label htmlFor={id}>
          <input {...shared} type="checkbox" defaultChecked={!!f.value} />{" "}
          {f.label || label(f.name)}
        </label>
      ) : (
        <input
          {...shared}
          type={f.type || "text"}
          defaultValue={
            f.type === "file" || f.type === "password"
              ? undefined
              : (f.value ?? "")
          }
          accept={f.accept}
          autoComplete={
            f.type === "password"
              ? "current-password"
              : f.name === "code"
                ? "one-time-code"
                : undefined
          }
        />
      )}
      {f.help && <small>{f.help}</small>}
      {f.errors?.map((e, i) => (
        <small className="field-error" key={i}>
          {e}
        </small>
      ))}
    </div>
  );
}
export function ActionForm({
  title,
  fields = [],
  hidden = {},
  button = "Save changes",
  path,
  children,
  confirm,
  errors = [],
}: {
  title?: string;
  fields?: Field[];
  hidden?: Record<string, string>;
  button?: string;
  path?: string;
  children?: ReactNode;
  confirm?: string;
  errors?: string[];
}) {
  const { submit } = useContext(Actions);
  const [busy, setBusy] = useState(false);
  async function send(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (confirm && !window.confirm(confirm)) return;
    const data = new FormData(e.currentTarget);
    setBusy(true);
    try {
      await submit(data, path);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form
      onSubmit={send}
      className={title ? "panel action-form" : "action-form"}
    >
      {title && <h2>{title}</h2>}
      {errors.map((e, i) => (
        <p className="flash error" key={i}>
          {e}
        </p>
      ))}
      {Object.entries(hidden).map(([name, value]) => (
        <input key={name} type="hidden" name={name} value={value} />
      ))}
      {fields.map((f) => (
        <Input key={f.name} field={f} />
      ))}
      {children}
      <button type="submit" disabled={busy}>
        {busy ? "Saving…" : button}
      </button>
    </form>
  );
}
export const field = (
  name: string,
  type = "text",
  value?: any,
  required = false,
): Field => ({ name, type, value, required });
export const select = (name: string, choices: any[], value?: any): Field => ({
  name,
  type: "select",
  value,
  options: choices.map((c) =>
    Array.isArray(c)
      ? { value: String(c[0]), label: String(c[1]) }
      : { value: String(c), label: label(String(c)) },
  ),
});

function AsyncChoice({ field: f }: { field: Field }) {
  const id = useId();
  const [q, setQ] = useState(""),
    [page, setPage] = useState(1),
    [pages, setPages] = useState(1);
  const [options, setOptions] = useState<{ value: string; label: string }[]>(
      [],
    ),
    [selected, setSelected] = useState<{ value: string; label: string }[]>([]),
    [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    const timeout = setTimeout(async () => {
      try {
        const url = new URL(f.optionsUrl!, location.origin);
        url.searchParams.set("q", q);
        url.searchParams.set("page", String(page));
        const response = await fetch(url, {
          signal: controller.signal,
          cache: "no-store",
        });
        const data = await response.json();
        if (!response.ok || !data.options)
          throw new Error("Unable to load choices. Refresh and try again.");
        setOptions(data.options);
        setPages(data.pages);
        setError("");
      } catch (e) {
        if (!controller.signal.aborted)
          setError(e instanceof Error ? e.message : "Unable to load choices.");
      }
    }, 150);
    return () => {
      clearTimeout(timeout);
      controller.abort();
    };
  }, [q, page, f.optionsUrl]);
  const values = [
    ...selected,
    ...options.filter((o) => !selected.some((s) => s.value === o.value)),
  ];
  return (
    <div className="field">
      <label htmlFor={id}>
        {f.label || label(f.name)}
        {f.required ? " *" : ""}
      </label>
      <input
        aria-label={"Search " + (f.label || label(f.name))}
        placeholder="Search choices…"
        value={q}
        onChange={(e) => {
          setQ(e.target.value);
          setPage(1);
        }}
      />
      <select
        id={id}
        name={f.name}
        multiple={f.multiple}
        required={f.required}
        value={
          f.multiple ? selected.map((s) => s.value) : selected[0]?.value || ""
        }
        onChange={(e) => {
          const ids = Array.from(e.target.selectedOptions).map((o) => o.value);
          setSelected(values.filter((v) => ids.includes(v.value)));
        }}
      >
        {!f.multiple && <option value="">Select an option</option>}
        {values.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
      {pages > 1 && (
        <div className="choice-pages">
          <button
            type="button"
            disabled={page === 1}
            onClick={() => setPage(page - 1)}
          >
            Previous
          </button>
          <small>
            Page {page} of {pages}
          </small>
          <button
            type="button"
            disabled={page === pages}
            onClick={() => setPage(page + 1)}
          >
            Next
          </button>
        </div>
      )}
      {error && <small className="field-error">{error}</small>}
      {f.help && <small>{f.help}</small>}
      {f.errors?.map((e, i) => (
        <small key={i} className="field-error">
          {e}
        </small>
      ))}
    </div>
  );
}
