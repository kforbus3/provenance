package logsbroker

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/kforbus3/provenance/backend/internal/app"
	"github.com/kforbus3/provenance/backend/internal/auth"
	"github.com/kforbus3/provenance/backend/internal/httpx"
	"github.com/kforbus3/provenance/backend/internal/models"
)

// Permissions. Searching is read-only; administering is the console that can
// delete an index or rewrite a retention policy, which is administering the audit
// trail itself and is deliberately a separate grant.
const (
	permLogsView       = "Logs.View"
	permLogsAdminister = "Logs.Administer"
)

// Mount attaches the log search routes and the console's two endpoints.
//
// Searching is read-only: there is nothing here that changes a log, because
// changing a log is not a thing an audit trail should offer. Retention is the
// collector's business.
func Mount(r chi.Router, d *app.Deps) {
	c := New(d.Cfg.Live().AldgateURL, d.Cfg.Live().AldgateUser, d.Cfg.Live().AldgatePassword)
	h := &handler{d: d, c: c}
	r.Group(func(pr chi.Router) {
		pr.Use(d.Auth.RequireAuth)
		pr.With(d.Auth.RequirePermission(permLogsView)).Get("/logs/search", h.search)
		pr.With(d.Auth.RequirePermission(permLogsView)).Get("/logs/hosts", h.hosts)
		pr.With(d.Auth.RequirePermission(permLogsView)).Get("/logs/status", h.status)
		pr.With(d.Auth.RequirePermission(permLogsView)).Post("/logs/console-token", h.consoleToken)
	})
	// The console's own authorization check, which nginx calls for every request
	// to /aldgate/. Authenticated by the console COOKIE rather than a bearer
	// header, because these are page loads the browser makes: see cookieAsBearer.
	r.Group(func(pr chi.Router) {
		pr.Use(cookieAsBearer)
		pr.Use(d.Auth.RequireAuth)
		pr.With(d.Auth.RequirePermission(permLogsView)).Get("/logs/console-authz", h.consoleAuthz)
	})
}

type handler struct {
	d *app.Deps
	c *Client
}

// senderScope returns the sender names this caller may see, and whether they may see
// everything the collector holds.
//
// A log line is host data. Before this, Logs.View meant every line from every machine
// the collector had ever heard from -- which in a multi-tenant deployment let one
// customer's administrator read another customer's authentication logs, hostnames and
// commands. That was demonstrated in QA: a customer tenant with zero hosts searched the
// collector and got the provider tenant's lines back.
//
// The rule: a caller sees lines from the hosts they can access. ListAccessibleHosts is
// already tenant-scoped by row-level security and access-scoped per user, so both
// boundaries come from the same place the rest of the product uses.
//
// Unrestricted is reserved for a provider-level super administrator, and exists for one
// concrete reason: a collector also holds lines from senders that are NOT enrolled hosts
// -- a switch, a firewall, a device someone pointed at it. Restricting that operator to
// enrolled hosts would hide exactly the traffic nobody is managing. In a single-tenant
// deployment the ordinary super admin IS the provider admin, so this keeps their view
// unchanged.
func (h *handler) senderScope(r *http.Request) (allow []string, unrestricted bool) {
	p := auth.MustPrincipal(r)
	if p == nil {
		return nil, false
	}
	if p.IsProviderAdmin() {
		return nil, true
	}
	hosts, err := h.d.Store.ListAccessibleHosts(r.Context(), p.UserID, false)
	if err != nil {
		// Fail closed: an error listing hosts must not widen the search.
		h.d.Log.Warn("log scope: list accessible hosts", "err", err)
		return nil, false
	}
	for i := range hosts {
		allow = append(allow, senderNames(hosts[i])...)
	}
	return allow, false
}

// senderNames is every name a host's log lines might arrive under: the collector
// shortens some senders, and a host enrolled by address sends under its own hostname.
func senderNames(h models.Host) []string {
	out := []string{}
	add := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			out = append(out, v)
		}
	}
	add(h.Hostname)
	if i := strings.Index(h.Hostname, "."); i > 0 {
		add(h.Hostname[:i])
	}
	add(h.Address)
	return out
}

// status says whether a collector is configured and reachable.
//
// Its own endpoint because "no logs" and "no collector" look identical in a
// search result and are completely different problems. The UI uses this to say
// which one it is instead of showing an empty table.
func (h *handler) status(w http.ResponseWriter, r *http.Request) {
	if h.c == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"configured": false,
			"hint": "Set PROV_ALDGATE_URL (and PROV_ALDGATE_USER / PROV_ALDGATE_PASSWORD) " +
				"to the Aldgate collector to search logs here.",
		})
		return
	}
	allow, unrestricted := h.senderScope(r)
	if !unrestricted && len(allow) == 0 {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"configured": true, "reachable": true, "url": h.c.BaseURL, "hostsSending": 0,
		})
		return
	}
	hosts, err := h.c.Hosts(r.Context(), "now-24h", allow)
	if err != nil && !IsNoData(err) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"configured": true, "reachable": false, "error": err.Error(),
			"url": h.c.BaseURL,
		})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"configured": true, "reachable": true, "url": h.c.BaseURL,
		"hostsSending": len(hosts),
	})
}

func (h *handler) hosts(w http.ResponseWriter, r *http.Request) {
	if h.c == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"hosts": []Bucket{}})
		return
	}
	allow, unrestricted := h.senderScope(r)
	if !unrestricted && len(allow) == 0 {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"hosts": []Bucket{}})
		return
	}
	hosts, err := h.c.Hosts(r.Context(), r.URL.Query().Get("since"), allow)
	if err != nil {
		if IsNoData(err) {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"hosts": []Bucket{}})
			return
		}
		httpx.WriteError(w, http.StatusBadGateway, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"hosts": hosts})
}

func (h *handler) search(w http.ResponseWriter, r *http.Request) {
	if h.c == nil {
		httpx.WriteError(w, http.StatusServiceUnavailable,
			"no log collector is configured — set PROV_ALDGATE_URL")
		return
	}
	q := r.URL.Query()
	minSev, _ := strconv.Atoi(q.Get("minSeverity"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	query := Query{
		Text:      strings.TrimSpace(q.Get("q")),
		Host:      strings.TrimSpace(q.Get("host")),
		Program:   strings.TrimSpace(q.Get("program")),
		MinSev:    minSev,
		Since:     strings.TrimSpace(q.Get("since")),
		Until:     strings.TrimSpace(q.Get("until")),
		Limit:     limit,
		Ascending: q.Get("order") == "asc",
	}

	allow, unrestricted := h.senderScope(r)
	if !unrestricted {
		if len(allow) == 0 {
			// No accessible hosts means no accessible log lines. Returning the whole
			// collector here is what the unscoped version did.
			httpx.WriteJSON(w, http.StatusOK, &Result{Entries: []Entry{}, ByHost: []Bucket{}, BySev: []Bucket{}})
			return
		}
		query.Hosts = allow
	}

	res, err := h.c.Search(r.Context(), query)
	if err != nil {
		if IsNoData(err) {
			httpx.WriteJSON(w, http.StatusOK, &Result{Entries: []Entry{}, ByHost: []Bucket{}, BySev: []Bucket{}})
			return
		}
		httpx.WriteError(w, http.StatusBadGateway, err.Error())
		return
	}

	// Recorded, including WHAT was searched for. A log system that cannot say who
	// went looking at which host's authentication messages is missing the part
	// that matters most about itself.
	h.audit(r, "logs.search", map[string]any{
		"q": query.Text, "host": query.Host, "program": query.Program,
		"minSeverity": query.MinSev, "since": query.Since, "until": query.Until,
		"matched": res.Total,
	})
	httpx.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) audit(r *http.Request, action string, detail map[string]any) {
	p := auth.MustPrincipal(r)
	ev := models.AuditEvent{
		Action: action, TargetKind: "logs", Detail: detail, IP: httpx.ClientIP(r),
	}
	if p != nil {
		id := p.UserID
		if id != uuid.Nil {
			ev.ActorID = &id
		}
		ev.ActorName = p.Username
	}
	_, _ = h.d.Store.AppendAudit(r.Context(), ev)
}
