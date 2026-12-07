"use client";
import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { ActionForm, field, select } from "./forms";
import { Payload, RecordData, rows, summary, label, safePath } from "./types";

export function Table({
  title,
  value,
  columns,
  actions,
}: {
  title: string;
  value: any;
  columns?: string[];
  actions?: (row: RecordData) => React.ReactNode;
}) {
  const path = usePathname();
  const query = useSearchParams();
  const items = rows(value);
  const cols =
    columns ||
    (items[0]
      ? Object.keys(items[0])
          .filter((k) => !["id", "href", "_type"].includes(k))
          .slice(0, 5)
      : []);
  function page(n: number) {
    const q = new URLSearchParams(query.toString());
    q.set(value.pageParam || "page", String(n));
    return path + "?" + q;
  }
  return (
    <section className="panel table-panel">
      <div className="panel-heading">
        <h2>{title}</h2>
        <span className="pill">{value?.total ?? items.length} records</span>
      </div>
      {items.length ? (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                {cols.map((c) => (
                  <th key={c}>{label(c)}</th>
                ))}
                {actions && <th>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {items.map((row, i) => (
                <tr key={row.id || i}>
                  {cols.map((c, j) => (
                    <td key={c}>
                      {j === 0 && row.href ? (
                        <Link href={safePath(row.href)}>{summary(row[c])}</Link>
                      ) : [
                          "status",
                          "state",
                          "severity",
                          "classification",
                          "role",
                          "health",
                        ].includes(c) ? (
                        <span
                          className={"badge " + String(row[c]).toLowerCase()}
                        >
                          {summary(row[c])}
                        </span>
                      ) : (
                        <span>{summary(row[c])}</span>
                      )}
                    </td>
                  ))}
                  {actions && <td className="table-actions">{actions(row)}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="empty">
          <strong>No records yet</strong>
          <p>
            Records will appear here as your team adds data or connects a
            source.
          </p>
        </div>
      )}
      {value?.pages > 1 && (
        <div className="pagination">
          {value.page > 1 && (
            <Link href={page(value.page - 1)}>← Previous</Link>
          )}
          <span>
            Page {value.page} of {value.pages}
          </span>
          {value.page < value.pages && (
            <Link href={page(value.page + 1)}>Next →</Link>
          )}
        </div>
      )}
    </section>
  );
}
export function Details({ title, item }: { title: string; item: RecordData }) {
  if (!item) return null;
  return (
    <section className="panel">
      <h2>{title}</h2>
      <dl className="details">
        {Object.entries(item)
          .filter(([k]) => !["id", "href", "_type"].includes(k))
          .map(([k, v]) => (
            <div key={k}>
              <dt>{label(k)}</dt>
              <dd>
                {typeof v === "object" &&
                v !== null &&
                !v.name &&
                !v.title &&
                !v.email ? (
                  <pre>{JSON.stringify(v, null, 2)}</pre>
                ) : (
                  summary(v)
                )}
              </dd>
            </div>
          ))}
      </dl>
    </section>
  );
}
function CreateLink({
  href,
  children,
}: {
  href: string;
  children: React.ReactNode;
}) {
  return (
    <Link className="button" href={href}>
      {children}
    </Link>
  );
}
function Auth({ p }: { p: Payload }) {
  const d = p.data;
  if (p.screen === "login")
    return (
      <>
        <h1>Welcome back.</h1>
        <p>Sign in to your security workspace.</p>
        <ActionForm
          fields={[
            {
              ...field("email", "email", undefined, true),
              label: "Work email",
            },
            {
              ...field("password", "password", undefined, true),
              label: "Password",
            },
          ]}
          button="Continue securely"
        />
        <Link href="/accounts/password/reset/">Forgot your password?</Link>
        <p className="muted">
          Multi-factor authentication is required for every account.
        </p>
      </>
    );
  if (p.screen === "mfa")
    return (
      <>
        <h1>
          {d.mode === "setup" ? "Protect your account." : "Verify it’s you."}
        </h1>
        <p>
          {d.mode === "setup"
            ? "Add this secret to your authenticator app, then enter its six-digit code."
            : "Enter a fresh authenticator code or an unused recovery code."}
        </p>
        {d.secret && (
          <>
            <pre data-testid="totp-secret">{d.secret}</pre>
            <details>
              <summary>Manual authenticator URI</summary>
              <pre>{d.uri}</pre>
            </details>
          </>
        )}
        <ActionForm
          fields={[
            {
              ...field("code", "text", undefined, true),
              label: "Authentication code",
            },
          ]}
          button="Verify and continue"
        />
      </>
    );
  if (p.screen === "recovery")
    return (
      <>
        <h1>Save your recovery codes.</h1>
        <p>Store these securely. Each code works once and is shown only now.</p>
        <div className="recovery-codes">
          {d.codes.map((code: string) => (
            <code key={code}>{code}</code>
          ))}
        </div>
        <CreateLink href="/">I’ve saved my codes — continue</CreateLink>
      </>
    );
  if (p.screen === "password_form")
    return (
      <>
        <h1>Account password</h1>
        <p>Use a unique password with at least 12 characters.</p>
        {d.form ? (
          <ActionForm
            fields={d.form.fields}
            errors={d.form.errors}
            button="Continue"
          />
        ) : (
          <p>This link is invalid or has expired.</p>
        )}
        <Link href="/accounts/login/">Return to sign in</Link>
      </>
    );
  if (p.screen === "password_done")
    return (
      <>
        <h1>Request received.</h1>
        <p>
          If you requested a reset and the account exists, check your inbox. If
          you changed your password, it is ready to use.
        </p>
        <CreateLink href="/accounts/login/">Return to sign in</CreateLink>
      </>
    );
  if (p.screen === "training")
    return (
      <>
        <h1>A moment to build awareness.</h1>
        <p>
          This security training does not collect passwords or personal
          information.
        </p>
        <ul>
          <li>Check the sender’s full address.</li>
          <li>Open trusted services from your own bookmark.</li>
          <li>Report unexpected payment or credential requests.</li>
          <li>Ask your security team when in doubt.</li>
        </ul>
        {[
          ["COMPLETED", "Complete this lesson"],
          ["REPORTED", "I reported this exercise"],
          ["SUPPRESSED", "Opt out"],
        ].map(([a, b]) => (
          <ActionForm key={a} hidden={{ action: a }} button={b} />
        ))}
        {d.recipient?.completed_at && <p>Lesson completion recorded.</p>}
      </>
    );
  return null;
}
export function Screen({ p }: { p: Payload }) {
  const d = p.data,
    sh = p.shell,
    s = p.screen;
  if (
    [
      "login",
      "mfa",
      "recovery",
      "password_form",
      "password_done",
      "training",
    ].includes(s)
  )
    return <Auth p={p} />;
  if (s === "form")
    return (
      <>
        <p className="description">{d.description}</p>
        <ActionForm
          title={d.title}
          fields={d.form.fields}
          errors={d.form.errors}
          button="Submit"
        />
      </>
    );
  if (s === "onboarding")
    return (
      <ActionForm
        title="Create your organization"
        fields={[
          {
            ...field("name", "text", undefined, true),
            label: "Organization name",
          },
        ]}
        button="Create workspace"
      />
    );
  if (s === "overview")
    return (
      <>
        <div className="stats">
          {d.stats.map((stat: RecordData) => (
            <Link
              className={"stat " + stat.tone}
              href={stat.href}
              key={stat.label}
            >
              <span>{stat.label}</span>
              <strong>{stat.value}</strong>
              <small>View details ↗</small>
            </Link>
          ))}
        </div>
        <div className="overview-grid">
          <section className="panel posture">
            <div className="panel-heading">
              <h2>Security posture</h2>
              <span className="pill">
                {sh.organization?.is_demo
                  ? "Demo observations"
                  : "Measured coverage"}
              </span>
            </div>
            <div className="score-circle">
              <strong>{d.score?.score ?? "—"}</strong>
              <span>out of 100</span>
            </div>
            <p>
              {d.score?.coverage
                ? `${d.score.coverage}% assessment coverage`
                : "Run authorized assessments to measure coverage."}
            </p>
            <p className="muted">
              A score reflects available evidence; no findings does not prove an
              asset is secure.
            </p>
          </section>
          <section className="panel">
            <div className="panel-heading">
              <h2>Findings by severity</h2>
              <span className="pill">{d.finding_count} open</span>
            </div>
            <div className="severity-bars">
              {d.severity.map((r: RecordData) => (
                <div key={r.name}>
                  <span>{r.name}</span>
                  <div className="bar-track">
                    <div
                      className={"bar " + r.class}
                      style={{
                        width:
                          Math.max(
                            2,
                            (r.count / Math.max(1, d.finding_count)) * 100,
                          ) + "%",
                      }}
                    />
                  </div>
                  <b>{r.count}</b>
                </div>
              ))}
            </div>
            <div className="health-row">
              <span>
                Endpoints online <b>{d.endpoints_online}</b>
              </span>
              <span>
                Offline <b>{d.endpoints_offline}</b>
              </span>
              <span>
                Assets <b>{d.asset_count}</b>
              </span>
            </div>
          </section>
        </div>
        <section className="panel">
          <div className="panel-heading">
            <h2>Finding activity</h2>
            <span className="muted">Past 14 days</span>
          </div>
          <div className="trend">
            {d.days.map((day: RecordData) => (
              <div key={day.date}>
                <span>{day.count}</span>
                <i style={{ height: Math.max(3, day.height) + "px" }} />
                <small>{day.date}</small>
              </div>
            ))}
          </div>
        </section>
        <Table
          title="Priority findings"
          value={d.top_findings}
          columns={["title", "asset", "severity", "status", "risk_score"]}
        />
        <div className="two-col">
          <Table
            title="Recent assessments"
            value={d.recent_scans}
            columns={["asset", "profile", "state"]}
          />
          <Table
            title="Recent activity"
            value={d.recent_activity}
            columns={["action", "actor", "created_at"]}
          />
        </div>
      </>
    );
  if (s === "assets")
    return (
      <>
        {d.can_add && <CreateLink href="/assets/new/">+ Add asset</CreateLink>}
        <Search />
        <Table
          title="Asset inventory"
          value={d.assets}
          columns={[
            "name",
            "asset_type",
            "environment",
            "criticality",
            "state",
          ]}
        />
      </>
    );
  if (s === "asset_detail")
    return (
      <>
        <div className="two-col">
          <Details title="Asset context" item={d.asset} />
          <div>
            <section className="panel">
              <h2>Verify ownership</h2>
              <p>
                Publish this TXT record at{" "}
                <code>_dpo-shield.{d.asset.hostname}</code> or in{" "}
                <code>/.well-known/dpo-shield-verification.txt</code>.
              </p>
              <pre>dpo-shield-verification={d.asset.verification_token}</pre>
              {d.can_write && (
                <ActionForm
                  hidden={{ action: "verify" }}
                  fields={[
                    select(
                      "method",
                      sh.is_platform_admin
                        ? ["DNS", "HTTP", "AGENT", "MANUAL", "CLOUD"]
                        : ["DNS", "HTTP", "AGENT"],
                      "DNS",
                    ),
                    field("evidence", "textarea"),
                  ]}
                  button="Verify ownership"
                />
              )}
            </section>
            {d.can_authorize && (
              <>
                <ActionForm
                  title="Authorize a limited scope"
                  hidden={{ action: "authorize" }}
                  fields={[
                    field("evidence", "textarea", undefined, true),
                    field("days", "number", 30),
                    ...(sh.is_platform_admin
                      ? [field("enhanced", "checkbox")]
                      : []),
                  ]}
                  button="Authorize scope"
                  confirm="Authorize assessments against the selected asset and profiles?"
                >
                  {rows(d.profiles).map((r) => (
                    <label className="check-field" key={r.id}>
                      <input type="checkbox" name="profiles" value={r.slug} />
                      {r.name} · {r.intrusiveness}
                    </label>
                  ))}
                </ActionForm>
                <ActionForm
                  title="Revoke authorization"
                  hidden={{ action: "revoke" }}
                  button="Revoke authorization"
                  confirm="Revoke authorization and cancel active scans?"
                />
              </>
            )}
            {d.can_monitor && (
              <ActionForm
                title="Availability"
                hidden={{ action: "monitor" }}
                button="Enable uptime & TLS monitoring"
              />
            )}
            {d.can_write && d.asset.asset_type === "EMAIL_DOMAIN" && (
              <ActionForm
                title="Email DNS posture"
                hidden={{ action: "domain-posture" }}
                fields={[field("selector")]}
                button="Check DNS posture"
              />
            )}
          </div>
        </div>
        <Table
          title="Authorization history"
          value={d.authorizations}
          columns={[
            "approved_by",
            "approved_profiles",
            "expires_at",
            "revoked_at",
            "evidence",
          ]}
        />
        {d.posture && (
          <Details title="Email authentication posture" item={d.posture} />
        )}
        <Table
          title="Asset findings"
          value={d.findings}
          columns={["title", "severity", "status"]}
        />
        <Table
          title="Asset assessments"
          value={d.scans}
          columns={["profile", "state", "started_at"]}
        />
      </>
    );
  if (s === "findings")
    return (
      <>
        <Search filters />
        <Table
          title="Vulnerabilities"
          value={d.findings}
          columns={["title", "asset", "severity", "status", "risk_score"]}
        />
      </>
    );
  if (s === "finding_detail")
    return (
      <>
        <div className="two-col">
          <Details title="Evidence & recommendation" item={d.finding} />
          <div>
            {d.can_write && (
              <>
                <ActionForm
                  title="Remediation workflow"
                  hidden={{ action: "transition" }}
                  fields={[
                    select("status", d.statuses, d.finding.status),
                    field("note", "textarea", undefined, true),
                    {
                      name: "verification_scan",
                      label: "Completed verification assessment",
                      type: "select",
                      optionsUrl:
                        "/api/ui/options/?kind=verification_scans&finding=" +
                        d.finding.id,
                    },
                  ]}
                  button="Update lifecycle"
                />
                <ActionForm
                  title="Assign remediation"
                  hidden={{ action: "assign" }}
                  fields={[
                    {
                      name: "owner",
                      label: "Remediation owner",
                      type: "select",
                      optionsUrl: "/api/ui/options/?kind=members",
                      required: true,
                    },
                    field("plan", "textarea", undefined, true),
                  ]}
                  button="Assign owner"
                />
              </>
            )}
            {d.can_approve && (
              <ActionForm
                title="Time-limited risk acceptance"
                hidden={{ action: "accept" }}
                fields={[
                  field("reason", "textarea", undefined, true),
                  field("controls", "textarea", undefined, true),
                  field("days", "number", 30),
                ]}
                button="Accept risk"
                confirm="Record this time-limited risk acceptance?"
              />
            )}
          </div>
        </div>
        <Table
          title="Finding timeline"
          value={d.history}
          columns={["old_status", "new_status", "actor", "note", "created_at"]}
        />
        <Table
          title="Remediation tasks"
          value={d.tasks}
          columns={["owner", "plan", "due_at", "completed_at"]}
        />
      </>
    );
  if (s === "scans")
    return (
      <>
        {d.can_scan && (
          <CreateLink href="/scans/new/">+ Start assessment</CreateLink>
        )}
        <Table
          title="Authorized assessments"
          value={d.scans}
          columns={["asset", "profile", "state", "progress", "started_at"]}
          actions={(r) =>
            d.can_scan && ["QUEUED", "RUNNING"].includes(r.state) ? (
              <ActionForm
                path={`/scans/${r.id}/cancel/`}
                button="Cancel"
                confirm="Cancel this assessment?"
              />
            ) : null
          }
        />
        {d.can_schedule && (
          <ActionForm
            title="Schedule passive assessments"
            fields={[
              ...d.schedule_form.fields,
              field("interval_hours", "number", 24),
            ]}
            errors={d.schedule_form.errors}
            button="Create schedule"
          />
        )}
        <Table
          title="Recurring schedules"
          value={d.schedules}
          columns={[
            "asset",
            "profile",
            "interval_hours",
            "next_run",
            "enabled",
          ]}
          actions={(r) =>
            d.can_schedule && r.enabled ? (
              <ActionForm
                hidden={{ action: "disable-schedule", schedule: r.id }}
                button="Disable"
              />
            ) : null
          }
        />
        <Table
          title="Safety profiles"
          value={d.profiles}
          columns={[
            "name",
            "engine",
            "intrusiveness",
            "max_rps",
            "timeout_seconds",
          ]}
        />
      </>
    );
  if (s === "incidents")
    return (
      <>
        {d.can_write && (
          <CreateLink href="/incidents/new/">+ Open incident</CreateLink>
        )}
        <Table
          title="Incident response"
          value={d.incidents}
          columns={["title", "severity", "status", "owner", "detected_at"]}
        />
      </>
    );
  if (s === "incident_detail")
    return (
      <>
        <div className="two-col">
          <Details title="Investigation" item={d.incident} />
          {d.can_write && (
            <ActionForm
              title="Update investigation"
              fields={[
                select("status", d.statuses, d.incident.status),
                field("note", "textarea", undefined, true),
                ...[
                  "root_cause",
                  "containment_notes",
                  "remediation",
                  "lessons_learned",
                ].map((k) => field(k, "textarea", d.incident[k])),
              ]}
              button="Update timeline"
            />
          )}
        </div>
        <Table
          title="Incident timeline"
          value={d.timeline}
          columns={["state", "note", "actor", "created_at"]}
        />
      </>
    );
  if (s === "phishing")
    return (
      <>
        <div className="toolbar">
          {d.can_upload && (
            <CreateLink href="/report-phishing/">
              Report suspicious email
            </CreateLink>
          )}
          {d.can_campaign && (
            <CreateLink href="/phishing/campaigns/new/">
              Create awareness training
            </CreateLink>
          )}
        </div>
        <div className="stats">
          <div className="stat">
            <span>Reports</span>
            <strong>{d.total}</strong>
          </div>
          <div className="stat danger">
            <span>High risk</span>
            <strong>{d.high}</strong>
          </div>
          <div className="stat teal">
            <span>Reviewed</span>
            <strong>{d.reviewed}</strong>
          </div>
        </div>
        <Table
          title="Email reports"
          value={d.emails}
          columns={["subject", "sender", "state", "classification", "risk"]}
        />
        <Table
          title="Awareness campaigns"
          value={d.campaigns}
          columns={["name", "state", "launched_at"]}
        />
      </>
    );
  if (s === "email_detail")
    return (
      <>
        <p className="notice">
          Static analysis supports investigation. Links are not visited and
          attachments are not executed.
        </p>
        <div className="two-col">
          <Details title="Message evidence" item={d.email} />
          {d.can_review && (
            <ActionForm
              title="Analyst decision"
              fields={[
                select(
                  "verdict",
                  ["INCONCLUSIVE", "BENIGN", "SUSPICIOUS", "MALICIOUS"],
                  d.email.analyst_verdict || "INCONCLUSIVE",
                ),
                field("notes", "textarea", d.email.analyst_notes),
              ]}
              button="Save verdict"
            />
          )}
        </div>
        <Table
          title="Extracted indicators"
          value={d.indicators}
          columns={["kind", "value", "signals"]}
        />
        <Table
          title="Quarantined attachments"
          value={d.attachments}
          columns={["filename", "mime", "size", "verdict"]}
          actions={(r) =>
            d.can_review ? (
              <ActionForm
                path={`/phishing/attachments/${r.id}/`}
                hidden={{ confirm: "yes" }}
                button="Download inert evidence"
                confirm="Download quarantined evidence? Do not execute this file."
              />
            ) : null
          }
        />
        <Table
          title="Related messages"
          value={d.related}
          columns={["subject", "sender", "classification"]}
        />
      </>
    );
  if (s === "campaign")
    return (
      <>
        <Details title="Awareness campaign" item={d.campaign} />
        <div className="toolbar">
          {d.can_approve && (
            <ActionForm
              hidden={{ action: "approve" }}
              button="Approve campaign"
              confirm="Approve this awareness exercise?"
            />
          )}
          {d.can_manage && (
            <ActionForm
              hidden={{ action: "launch" }}
              button="Launch campaign"
              confirm="Send this approved training exercise to its selected recipients?"
            />
          )}
        </div>
        <Table
          title="Recipients"
          value={d.recipients}
          columns={[
            "user",
            "delivery_state",
            "clicked_at",
            "completed_at",
            "reported_at",
          ]}
        />
      </>
    );
  if (s === "reports")
    return (
      <>
        {d.can_create && (
          <ActionForm
            title="Generate an evidence report"
            fields={[select("kind", d.kinds)]}
            button="Generate report"
          />
        )}
        <Table
          title="Reports & evidence"
          value={d.reports}
          columns={["title", "kind", "created_at"]}
          actions={(r) => (
            <div className="download-links">
              {["pdf", "csv", "xlsx"].map((ext) => (
                <a key={ext} href={`/api/ui/reports/${r.id}/${ext}/`} download>
                  {ext.toUpperCase()} ↓
                </a>
              ))}
            </div>
          )}
        />
      </>
    );
  if (s === "integrations")
    return (
      <>
        <CreateLink href="/integrations/new/">
          + Configure integration
        </CreateLink>
        <p className="notice">
          Worker heartbeat: {summary(d.worker_heartbeat)}. Credentials are
          encrypted and write-only.
        </p>
        <Table
          title="Security integrations"
          value={d.integrations}
          columns={[
            "name",
            "kind",
            "enabled",
            "approved",
            "health",
            "events_synced_until",
            "last_error",
          ]}
          actions={(r) => (
            <div>
              <ActionForm
                path={`/integrations/${r.id}/action/`}
                hidden={{ action: "health" }}
                button="Test connection"
              />
              {sh.is_platform_admin && !r.approved && (
                <ActionForm
                  path={`/integrations/${r.id}/action/`}
                  hidden={{ action: "approve" }}
                  button="Approve"
                />
              )}
              {r.kind === "WAZUH" && (
                <ActionForm
                  path={`/integrations/${r.id}/action/`}
                  hidden={{ action: "sync" }}
                  button="Synchronize"
                />
              )}
            </div>
          )}
        />
        <Table
          title="Intelligence feeds"
          value={d.feeds}
          columns={["name", "last_success", "records", "last_error"]}
        />
      </>
    );
  if (s === "team")
    return (
      <>
        <Table
          title="Team members"
          value={d.members}
          columns={["user", "role", "active"]}
          actions={(r) => (
            <ActionForm
              hidden={{ action: "membership", member: r.id }}
              fields={[
                select("role", d.roles, r.role),
                field("active", "checkbox", r.active),
              ]}
              button="Update access"
              confirm="Apply this member’s access changes?"
            />
          )}
        />
        <ActionForm
          title="Add a team member"
          fields={d.form.fields}
          errors={d.form.errors}
          button="Create member"
        />
      </>
    );
  if (s === "settings")
    return (
      <div className="two-col">
        <ActionForm
          title="Organization policy"
          hidden={{ action: "policy" }}
          fields={[
            select(
              "ai_mode",
              [
                "DISABLED",
                "LOCAL_MODEL",
                "REDACTED_EXTERNAL",
                "CUSTOMER_APPROVED_EXTERNAL",
              ],
              sh.organization.ai_mode,
            ),
            select(
              "retention_days",
              ["90", "180", "365"],
              String(sh.organization.retention_days),
            ),
            field("sla_days", "number", sh.organization.critical_sla_days),
            field(
              "notification_email",
              "email",
              sh.organization.notification_email,
            ),
          ]}
          button="Save policy"
        />
        <div>
          <section className="panel">
            <h2>Assessment kill switch</h2>
            <p>
              Current state: {sh.organization.scan_paused ? "Paused" : "Active"}
              . Platform AI mode: {d.ai_platform_mode}.
            </p>
            <ActionForm
              hidden={{ action: "pause" }}
              button={
                sh.organization.scan_paused
                  ? "Resume assessments"
                  : "Pause assessments"
              }
              confirm="Change your organization’s assessment pause state?"
            />
            {sh.is_platform_admin && (
              <ActionForm
                hidden={{ action: "global-pause" }}
                button="Toggle platform pause"
                confirm="Change assessment pause state for every organization?"
              />
            )}
          </section>
          <section className="panel">
            <h2>Account security</h2>
            <p>
              <Link href="/accounts/sessions/">
                Sessions, API tokens and recovery codes
              </Link>
            </p>
            <Link href="/accounts/password/change/">Change password</Link>
          </section>
        </div>
      </div>
    );
  if (s === "compliance")
    return (
      <>
        <p className="notice">
          Readiness evidence supports review; it is not a certification.
        </p>
        {rows(d.controls).map((r) => (
          <section className="panel" key={r.control.id}>
            <h2>
              {r.control.code} · {r.control.title}
            </h2>
            <p className="muted">{summary(r.control.framework)}</p>
            <p>{r.control.guidance}</p>
            <p>State: {r.assessment?.state || "Not assessed"}</p>
            {d.can_write ? (
              <ActionForm
                hidden={{ control: r.control.id }}
                fields={[
                  select(
                    "state",
                    [
                      "IMPLEMENTED",
                      "PARTIALLY_IMPLEMENTED",
                      "NOT_IMPLEMENTED",
                      "NOT_APPLICABLE",
                    ],
                    r.assessment?.state || "NOT_IMPLEMENTED",
                  ),
                  field("evidence", "textarea", r.assessment?.evidence, true),
                ]}
                button="Save readiness evidence"
              />
            ) : (
              <p>{r.assessment?.evidence}</p>
            )}
          </section>
        ))}
      </>
    );
  if (s === "copilot")
    return (
      <>
        <p className="notice">
          Platform mode: {d.platform_mode}. Tenant consent and platform policy
          must both permit AI processing.
        </p>
        <ActionForm
          title="Explain a finding"
          fields={[
            {
              name: "finding",
              type: "select",
              optionsUrl: "/api/ui/options/?kind=findings",
              required: true,
            },
            field(
              "question",
              "textarea",
              "Explain the evidence and suggest remediation.",
              true,
            ),
          ]}
          button="Ask copilot"
        />
        {d.answer && (
          <section className="panel">
            <h2>Analysis</h2>
            <pre>{d.answer}</pre>
          </section>
        )}
      </>
    );
  if (s === "soc")
    return (
      <>
        <Table
          title="Security events"
          value={d.events}
          columns={["title", "severity", "source", "asset", "timestamp"]}
        />
        <Table
          title="Agent activity telemetry"
          value={d.telemetry}
          columns={["agent_id", "tool", "action", "risk", "success"]}
        />
      </>
    );
  if (s === "endpoints")
    return (
      <Table
        title="Endpoint security"
        value={d.endpoints}
        columns={["name", "os", "ip", "status", "last_heartbeat"]}
      />
    );
  if (s === "endpoint_detail")
    return (
      <>
        <Details title="Endpoint details" item={d.endpoint} />
        {d.can_sync && <ActionForm button="Refresh inventory" />}
        <Table
          title="Endpoint events"
          value={d.events}
          columns={["title", "severity", "source", "timestamp"]}
        />
      </>
    );
  if (s === "web_security")
    return (
      <>
        <Table
          title="Availability monitors"
          value={d.monitors}
          columns={["asset", "enabled", "last_up", "last_checked"]}
        />
        <Table
          title="TLS certificates"
          value={d.certificates}
          columns={["asset", "valid", "expires_at", "issuer"]}
        />
        <Table
          title="Email domain posture"
          value={d.domains}
          columns={["asset", "spf", "dmarc", "dkim_selector", "notes"]}
        />
      </>
    );
  if (s === "audit")
    return (
      <>
        <Search />
        <Table
          title="Audit trail"
          value={d.audit}
          columns={[
            "action",
            "actor",
            "object_type",
            "object_id",
            "created_at",
          ]}
        />
      </>
    );
  if (s === "search")
    return (
      <>
        <Search />
        <section className="panel">
          <h2>Search results</h2>
          {d.results.length ? (
            d.results.map((r: RecordData, i: number) => (
              <Link className="result" href={safePath(r.url)} key={i}>
                <span className="pill">{r.label}</span>
                {r.title} →
              </Link>
            ))
          ) : (
            <p>No matching records in your permitted scope.</p>
          )}
        </section>
      </>
    );
  if (s === "notifications")
    return (
      <Table
        title="Notifications"
        value={d.notifications}
        columns={["title", "body", "severity", "created_at"]}
        actions={(r) =>
          !r.read_at ? (
            <ActionForm hidden={{ notification: r.id }} button="Mark read" />
          ) : (
            <span>Read</span>
          )
        }
      />
    );
  if (s === "sessions")
    return (
      <>
        <Table
          title="Device sessions"
          value={d.devices}
          columns={["user_agent", "ip", "created_at", "revoked_at"]}
          actions={(r) =>
            !r.revoked_at ? (
              <ActionForm
                hidden={{ device: r.id }}
                button="Revoke session"
                confirm="Revoke this session?"
              />
            ) : null
          }
        />
        <Table
          title="API tokens"
          value={d.tokens}
          columns={["label", "expires_at"]}
          actions={(r) => (
            <ActionForm hidden={{ token_id: r.id }} button="Revoke token" />
          )}
        />
        <Table
          title="Sign-in attempts"
          value={d.logins}
          columns={["created_at", "success", "ip"]}
        />
        <ActionForm
          title="Replace recovery codes"
          path="/accounts/recovery/rotate/"
          fields={[field("code", "text", undefined, true)]}
          button="Replace codes"
          confirm="Invalidate all previous recovery codes?"
        />
        <Link href="/accounts/password/change/">Change password</Link>
      </>
    );
  if (s === "error")
    return (
      <section className="panel">
        <h2>
          {d.status === 403
            ? "Access denied"
            : d.status === 404
              ? "Page not found"
              : "Unable to complete this request"}
        </h2>
        <p>Check your organization permissions or return to the workspace.</p>
        <Link href="/">Return to overview</Link>
      </section>
    );
  return (
    <section className="panel">
      <h2>Page unavailable</h2>
      <p>Refresh to try again.</p>
    </section>
  );
}
function Search({ filters = false }: { filters?: boolean }) {
  const q = useSearchParams();
  return (
    <form className="search-bar" method="get">
      <input
        name="q"
        aria-label="Search records"
        placeholder="Search records…"
        defaultValue={q.get("q") || ""}
      />
      {filters && (
        <>
          <select
            name="severity"
            aria-label="Severity"
            defaultValue={q.get("severity") || ""}
          >
            <option value="">All severities</option>
            {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
          <input
            name="status"
            aria-label="Finding status"
            placeholder="Status (optional)"
            defaultValue={q.get("status") || ""}
          />
        </>
      )}
      <button>Search</button>
    </form>
  );
}
