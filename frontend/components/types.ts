export type RecordData = { [key: string]: any }; // JSON from the explicit, allowlisted server presentation schema.
export type Field = {
  name: string;
  label?: string;
  type?: string;
  value?: any;
  required?: boolean;
  help?: string;
  errors?: string[];
  options?: { value: string; label: string }[];
  multiple?: boolean;
  optionsUrl?: string;
  maxLength?: number;
  accept?: string;
};
export type Payload = {
  app: string;
  screen: string;
  title: string;
  data: RecordData;
  shell: RecordData;
  user: RecordData | null;
  csrfToken: string;
  messages: { level: string; text: string }[];
};
export const rows = (value: any): RecordData[] =>
  Array.isArray(value) ? value : value?.items || [];
export const label = (value: string) =>
  value.replace(/_/g, " ").replace(/\b\w/g, (x) => x.toUpperCase());
export function summary(value: any): string {
  if (value == null || value === "") return "—";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "object")
    return (
      value.name ||
      value.title ||
      value.email ||
      value.cve_id ||
      JSON.stringify(value)
    );
  return String(value);
}
export function safePath(value: string) {
  return typeof value === "string" &&
    value.startsWith("/") &&
    !value.startsWith("//") &&
    !value.includes("\\")
    ? value
    : "/";
}
