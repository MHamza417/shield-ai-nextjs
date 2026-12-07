"use client";
import Link from "next/link";
import { usePathname, useSearchParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  Bell,
  Menu,
  ShieldCheck,
  Search,
  ChevronRight,
  LogOut,
  Activity,
  LayoutDashboard,
  Boxes,
  ShieldAlert,
  Radar,
  Monitor,
  Globe,
  MailWarning,
  ScanLine,
  Siren,
  ListChecks,
  FileChartColumn,
  Sparkles,
  Plug,
  Users,
  Settings,
  History,
} from "lucide-react";
import { Payload, safePath } from "./types";
import { Actions, ActionForm, select } from "./forms";
import { Screen } from "./screens";
const icons: Record<string, typeof ShieldCheck> = {
  "layout-dashboard": LayoutDashboard,
  boxes: Boxes,
  "shield-alert": ShieldAlert,
  radar: Radar,
  monitor: Monitor,
  globe: Globe,
  "mail-warning": MailWarning,
  "scan-line": ScanLine,
  siren: Siren,
  "list-checks": ListChecks,
  "file-chart-column": FileChartColumn,
  sparkles: Sparkles,
  plug: Plug,
  users: Users,
  "settings-2": Settings,
  history: History,
};
export default function Workspace() {
  const pathname = usePathname(),
    query = useSearchParams(),
    router = useRouter();
  const path = pathname + (query.size ? "?" + query.toString() : "");
  const [p, setPayload] = useState<Payload | null>(null),
    [error, setError] = useState(""),
    [loading, setLoading] = useState(true),
    [menu, setMenu] = useState(false);
  const active = useRef(0);
  const load = useCallback(async () => {
    const generation = ++active.current;
    setLoading(true);
    setError("");
    try {
      let response = await fetch("/api/ui" + path, {
        cache: "no-store",
        credentials: "same-origin",
      });
      let data = await response.json();
      if (generation !== active.current) return;
      if (data.redirect) {
        router.replace(safePath(data.redirect));
        return;
      }
      if (!data.screen)
        throw new Error(data.error || "Unable to load this page.");
      setPayload(data);
    } catch (e) {
      if (generation === active.current)
        setError(e instanceof Error ? e.message : "Connection failed.");
    } finally {
      if (generation === active.current) setLoading(false);
    }
  }, [path, router]);
  useEffect(() => {
    setPayload(null);
    setMenu(false);
    void load();
    return () => {
      active.current++;
    };
  }, [load]);
  async function submit(data: FormData, target = path) {
    setError("");
    if (!p) return;
    data.set("csrfmiddlewaretoken", p.csrfToken);
    try {
      const response = await fetch("/api/ui" + safePath(target), {
        method: "POST",
        body: data,
        headers: { "X-CSRFToken": p.csrfToken },
        credentials: "same-origin",
        cache: "no-store",
      });
      if (response.headers.get("content-disposition")?.includes("attachment")) {
        const blob = await response.blob();
        const href = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = href;
        link.download =
          response.headers
            .get("content-disposition")
            ?.match(/filename="([^"]+)"/)?.[1] || "evidence.bin";
        link.click();
        setTimeout(() => URL.revokeObjectURL(href), 1000);
        return;
      }
      const result = await response.json();
      if (result.redirect) {
        const next = safePath(result.redirect);
        if (next === path) await load();
        else router.push(next);
        return;
      }
      if (result.screen) {
        setPayload(result);
        return;
      }
      throw new Error(
        result.error ||
          result.detail ||
          "Unable to save. Refresh the page and try again.",
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed.");
    }
  }
  const authenticated = !!p?.user;
  const authScreen =
    !authenticated ||
    ["mfa", "recovery", "password_form", "password_done", "training"].includes(
      p?.screen || "",
    );
  return (
    <Actions.Provider value={{ submit }}>
      {authScreen ? (
        <main className="auth-page">
          <div className="auth-visual">
            <div className="brand">
              <img src="/shield.svg" alt="" />
              <span>
                SHIELD <b>AI</b>
                <small>BY DIGITAL PORTAL OFFICIAL</small>
              </span>
            </div>
            <div className="auth-pitch">
              <span className="eyebrow">CLARITY. CONTROL. CONFIDENCE.</span>
              <h2>
                Your security.
                <br />
                One clear view.
              </h2>
              <p>
                Bring your assets, investigations and security evidence into one
                protected workspace.
              </p>
              <div className="auth-assurance">
                <ShieldCheck size={20} /> Organization access · MFA protected
              </div>
            </div>
            <span className="auth-copyright">
              DPO Shield AI Security Center
            </span>
          </div>
          <div className="auth-content">
            <div className="auth-card">
              <div className="mobile-brand">DPO Shield AI</div>
              {error && (
                <p className="flash error" role="alert">
                  {error}
                </p>
              )}
              {p?.data.error && (
                <p className="flash error" role="alert">
                  {p.data.error}
                </p>
              )}
              {loading ? (
                <Loading />
              ) : p ? (
                <Screen p={p} />
              ) : (
                <button onClick={() => void load()}>Retry connection</button>
              )}
            </div>
          </div>
        </main>
      ) : (
        <div className="workspace">
          <aside className={menu ? "sidebar open" : "sidebar"}>
            <Link href="/" className="brand">
              <img src="/shield.svg" alt="" />
              <span>
                SHIELD <b>AI</b>
                <small>SECURITY CENTER</small>
              </span>
            </Link>
            <div className="org-card">
              <span className="org-avatar">
                {p.shell.organization?.name?.[0] || "S"}
              </span>
              <div>
                <strong>{p.shell.organization?.name || "Workspace"}</strong>
                <small>{p.shell.membership?.role?.replace(/_/g, " ")}</small>
              </div>
            </div>
            <p className="nav-label">WORKSPACE</p>
            <nav aria-label="Main navigation">
              {p.shell.nav?.map((item: any) => {
                const Icon = icons[item.icon] || ShieldCheck;
                return (
                  <Link
                    key={item.url}
                    href={item.url}
                    className={item.active ? "active" : ""}
                  >
                    <Icon size={18} />
                    <span>{item.label}</span>
                    {item.active && <ChevronRight size={14} />}
                  </Link>
                );
              })}
            </nav>
            <div className="sidebar-footer">
              <ShieldCheck size={18} />
              <div>
                <strong>MFA protected</strong>
                <small>Access verified for this session</small>
              </div>
            </div>
          </aside>
          {menu && (
            <button
              aria-label="Close menu"
              className="menu-scrim"
              onClick={() => setMenu(false)}
            />
          )}
          <div className="main-column">
            <header className="topbar">
              <button
                className="icon-button menu-button"
                onClick={() => setMenu(!menu)}
                aria-label="Toggle navigation"
              >
                <Menu />
              </button>
              <form action="/search/" className="global-search">
                <Search size={17} />
                <input
                  name="q"
                  aria-label="Search workspace"
                  placeholder="Search your security workspace…"
                />
              </form>
              <Link
                href="/notifications/"
                className="icon-button notification"
                aria-label="Notifications"
              >
                <Bell size={20} />
                {p.shell.unread_count > 0 && (
                  <span>{p.shell.unread_count}</span>
                )}
              </Link>
              <Link href="/accounts/sessions/" className="user-pill">
                <span>{p.user?.first_name?.[0] || p.user?.email?.[0]}</span>
                <div>
                  <strong>{p.user?.first_name || p.user?.email}</strong>
                  <small>Account security</small>
                </div>
              </Link>
              <button
                className="icon-button"
                aria-label="Sign out"
                onClick={() => void submit(new FormData(), "/accounts/logout/")}
              >
                <LogOut size={19} />
              </button>
            </header>
            <main className="main-content">
              <div className="heading">
                <div>
                  <span className="eyebrow">DPO SHIELD SECURITY CENTER</span>
                  <h1>{p.title}</h1>
                  <p>Understand your exposure. Take action with confidence.</p>
                </div>
                <div className="workspace-status">
                  <Activity size={15} />
                  {p.shell.organization?.is_demo
                    ? "Demo workspace"
                    : "Security workspace"}
                </div>
              </div>
              {error && (
                <p className="flash error" role="alert">
                  {error}
                </p>
              )}
              {p.messages?.map((m, i) => (
                <p className={"flash " + m.level} role="status" key={i}>
                  {m.text}
                </p>
              ))}
              {p.data.error && (
                <p className="flash error" role="alert">
                  {p.data.error}
                </p>
              )}
              {p.shell.organization?.scan_paused && (
                <p className="notice">
                  Assessments are paused for this organization.
                </p>
              )}
              {p.shell.organizations?.length > 1 && (
                <details className="switch-org">
                  <summary>Switch organization</summary>
                  <ActionForm
                    path="/accounts/switch/"
                    fields={[
                      select(
                        "organization",
                        p.shell.organizations.map((r: any) => [
                          r.organization.id,
                          r.organization.name,
                        ]),
                        p.shell.organization?.id,
                      ),
                    ]}
                    button="Switch workspace"
                  />
                </details>
              )}
              {loading ? <Loading /> : <Screen p={p} />}
              <footer className="page-footer">
                DPO Shield AI · Authorized security operations
              </footer>
            </main>
          </div>
        </div>
      )}
    </Actions.Provider>
  );
}
function Loading() {
  return (
    <div className="loading" role="status">
      <span />
      Loading your workspace…
    </div>
  );
}
