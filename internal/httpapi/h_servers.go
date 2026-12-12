package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"cloudbackupmanager/internal/helperbin"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/sshx"
	"cloudbackupmanager/internal/users"
	"cloudbackupmanager/internal/version"
)

// remoteTimeout bounds a single remote operation triggered by the UI.
const remoteTimeout = 90 * time.Second

// writeServerError maps service errors to API responses.
func (a *API) writeServerError(w http.ResponseWriter, r *http.Request, err error) {
	var fe servers.FieldErrors
	var se *sshx.Error
	var pe *privsession.ExecError
	var he *servers.HelperError
	switch {
	case errors.As(err, &fe):
		writeFieldErrors(w, fe)
	case errors.Is(err, servers.ErrNotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Server not found.")
	case errors.As(err, &se):
		detail := map[string]any{}
		if se.Presented != nil {
			detail["host_key"] = se.Presented
		}
		status := http.StatusBadGateway
		if se.Code == sshx.CodeHostKeyChanged || se.Code == sshx.CodeHostKeyUnknown {
			status = http.StatusConflict
		}
		writeErrorDetail(w, status, se.Code, se.Message, detail)
	case errors.As(err, &pe):
		writeError(w, http.StatusBadGateway, pe.Code, pe.Message)
	case errors.As(err, &he):
		writeErrorDetail(w, http.StatusBadGateway, he.Code, he.Message, map[string]any{"steps": he.Steps})
	case errors.Is(err, privsession.ErrNoSession):
		writeError(w, http.StatusConflict, "PRIVILEGED_SESSION_REQUIRED", "A privileged session is required.")
	case strings.Contains(err.Error(), "FOREIGN KEY constraint"):
		writeError(w, http.StatusConflict, "SERVER_HAS_JOBS", "Delete the backup jobs of this server first.")
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "REMOTE_TIMEOUT", "The remote operation timed out.")
	default:
		a.internalError(w, r, err)
	}
}

// serverView adds per-user information to the stored server.
type serverView struct {
	*servers.Server
	PrivilegedSession *privsession.Info `json:"privileged_session"`
	// Operation is set while a helper action or a restore runs.
	Operation *serverOp `json:"operation,omitempty"`
}

func (a *API) viewServer(r *http.Request, s *servers.Server) serverView {
	v := serverView{Server: s}
	if op, ok := a.ops.get(s.ID); ok {
		v.Operation = &op
	} else if a.engine != nil && a.engine.ServerLocked(s.ID) {
		v.Operation = &serverOp{Kind: "restore"}
	}
	if u := currentUser(r); u.Role == users.RoleAdministrator {
		if info, ok := a.priv.Get(u.ID, s.ID); ok {
			v.PrivilegedSession = &info
		}
	}
	return v
}

func (a *API) serverList(w http.ResponseWriter, r *http.Request) {
	list, err := a.servers.Store().List(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	q := r.URL.Query()
	status, search := q.Get("status"), strings.ToLower(strings.TrimSpace(q.Get("q")))
	out := []serverView{}
	for _, s := range list {
		if status != "" && s.Status != status {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(s.Name+" "+s.Host+" "+s.Description), search) {
			continue
		}
		out = append(out, a.viewServer(r, s))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (a *API) serverGet(w http.ResponseWriter, r *http.Request) {
	s, err := a.servers.Store().Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.viewServer(r, s))
}

func (a *API) serverCreate(w http.ResponseWriter, r *http.Request) {
	var in servers.Input
	if !decode(w, r, &in) {
		return
	}
	s, err := a.servers.Create(r.Context(), actor(r), in)
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, a.viewServer(r, s))
}

// serverUpdate changes name, description, host and port. Credentials are
// replaced through a dedicated endpoint that verifies them first.
func (a *API) serverUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Host        string `json:"host"`
		SSHPort     int    `json:"ssh_port"`
	}
	if !decode(w, r, &body) {
		return
	}
	in := servers.Input{Name: body.Name, Description: body.Description, Host: body.Host, SSHPort: body.SSHPort}
	s, err := a.servers.UpdateBasics(r.Context(), actor(r), r.PathValue("id"), in)
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.viewServer(r, s))
}

func (a *API) serverDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requireStepUp(w, r) {
		return
	}
	// Optionally uninstall the helper first (needs a privileged session).
	if r.URL.Query().Get("remove_helper") == "true" {
		ctx, cancel := remoteCtx(r)
		defer cancel()
		if _, err := a.servers.RemoveHelper(ctx, actor(r), r.PathValue("id")); err != nil {
			a.writeServerError(w, r, err)
			return
		}
	}
	if err := a.servers.Delete(r.Context(), actor(r), r.PathValue("id")); err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func remoteCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), remoteTimeout)
}

func (a *API) serverTestConnection(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := remoteCtx(r)
	defer cancel()
	res, err := a.servers.TestConnection(ctx, actor(r), r.PathValue("id"))
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	// A successful login also collects system facts for the next wizard step.
	if res.Result == servers.ResultConnected {
		if s, err := a.servers.HealthCheck(ctx, r.PathValue("id")); err == nil {
			res.Server = s
		}
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) serverTrustHostKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !strings.HasPrefix(body.Fingerprint, "SHA256:") {
		writeFieldErrors(w, map[string]string{"fingerprint": "must be a SHA256 fingerprint"})
		return
	}
	ctx, cancel := remoteCtx(r)
	defer cancel()
	s, err := a.servers.TrustHostKey(ctx, actor(r), r.PathValue("id"), body.Fingerprint)
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.viewServer(r, s))
}

func (a *API) serverReplaceCredentials(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username      string `json:"username"`
		AuthType      string `json:"auth_type"`
		Password      string `json:"password"`
		PrivateKey    string `json:"private_key"`
		KeyPassphrase string `json:"key_passphrase"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	in := servers.Input{Username: strings.TrimSpace(body.Username), AuthType: body.AuthType, Password: body.Password,
		PrivateKey: body.PrivateKey, KeyPassphrase: body.KeyPassphrase}
	ctx, cancel := remoteCtx(r)
	defer cancel()
	res, err := a.servers.ReplaceCredentials(ctx, actor(r), r.PathValue("id"), in)
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) serverHealthCheck(w http.ResponseWriter, r *http.Request) {
	if !a.ops.begin(r.PathValue("id"), "check") {
		writeError(w, http.StatusConflict, "SERVER_BUSY", "Another action is running on this server.")
		return
	}
	defer a.ops.end(r.PathValue("id"))
	ctx, cancel := remoteCtx(r)
	defer cancel()
	s, err := a.servers.HealthCheck(ctx, r.PathValue("id"))
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a.viewServer(r, s))
}

// healthCheckParallel limits how many servers are checked at the same time.
const healthCheckParallel = 4

// serverHealthCheckAll checks every server in the background and returns at
// once. Servers with a running action are skipped; the others show the
// operation "check" until their result is stored.
func (a *API) serverHealthCheckAll(w http.ResponseWriter, r *http.Request) {
	list, err := a.servers.Store().List(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	ids := []string{}
	for _, s := range list {
		if a.engine != nil && a.engine.ServerLocked(s.ID) {
			continue
		}
		if a.ops.begin(s.ID, "check") {
			ids = append(ids, s.ID)
		}
	}
	base := context.WithoutCancel(r.Context())
	go func() {
		sem := make(chan struct{}, healthCheckParallel)
		for _, id := range ids {
			sem <- struct{}{}
			go func(id string) {
				defer func() { <-sem }()
				defer a.ops.end(id)
				ctx, cancel := context.WithTimeout(base, remoteTimeout)
				defer cancel()
				if _, err := a.servers.HealthCheck(ctx, id); err != nil {
					a.log.Info("health check failed", "server", id, "error", err)
				}
			}(id)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"started": len(ids)})
}

func (a *API) privilegedGet(w http.ResponseWriter, r *http.Request) {
	info, ok := a.priv.Get(currentUser(r).ID, r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"active": true, "session": info})
}

// privilegedStart validates the elevation data and starts a privileged
// session. The password only lives in memory (see privsession).
func (a *API) privilegedStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Method      string `json:"method"`
		UseSameUser bool   `json:"use_same_user"`
		Username    string `json:"username"`
		Password    string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	body.Username = strings.TrimSpace(body.Username)
	fields := map[string]string{}
	switch body.Method {
	case privsession.MethodSudo:
		if !body.UseSameUser {
			if !servers.ValidUsername(body.Username) {
				fields["username"] = "must be a valid Linux user name"
			}
			if body.Password == "" {
				fields["password"] = "required for a separate login"
			}
		}
	case privsession.MethodSu:
		if body.Password == "" {
			fields["password"] = "the root password is required"
		}
	case privsession.MethodRoot:
		body.Username = "root"
		if body.Password == "" {
			fields["password"] = "the root password is required"
		}
	default:
		fields["method"] = "must be sudo, su or root"
	}
	if len(body.Password) > 1024 {
		fields["password"] = "too long"
	}
	if len(fields) > 0 {
		writeFieldErrors(w, fields)
		return
	}
	g := privsession.Grant{Method: body.Method, SameUser: body.Method == privsession.MethodSudo && body.UseSameUser,
		Username: body.Username, Password: []byte(body.Password)}
	body.Password = ""
	ctx, cancel := remoteCtx(r)
	defer cancel()
	res, err := a.servers.StartPrivileged(ctx, actor(r), r.PathValue("id"), g)
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) privilegedEnd(w http.ResponseWriter, r *http.Request) {
	ended := a.servers.EndPrivileged(r.Context(), actor(r), r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]bool{"ended": ended})
}

func (a *API) privilegedList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": orEmpty(a.priv.ListForUser(currentUser(r).ID))})
}

// helperInfo describes the installed and the bundled helper version.
func (a *API) helperInfo(w http.ResponseWriter, r *http.Request) {
	s, err := a.servers.Store().Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"installed_version": s.HelperVersion,
		"expected_version":  version.Version,
		"protocol":          version.RemoteProtocolVersion,
		"min_protocol":      version.MinRemoteProtocolVersion,
		"status":            s.HelperStatus,
		"install_path":      remote.InstallDir,
		"config_path":       remote.ConfigDir,
		"state_path":        remote.StateDir,
		"sudoers_path":      remote.SudoersPath,
		// Unknown architecture (new server before its first health check):
		// the installation determines it first, so there is nothing to warn
		// about yet.
		"binary_available":  s.Architecture == "" || helperbin.Available(s.Architecture),
		"architecture":      s.Architecture,
		"last_health_check": s.LastHealthCheckAt,
	})
}

// helperInstall installs, updates or repairs the helper.
func (a *API) helperInstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	if !decode(w, r, &body) {
		return
	}
	switch body.Mode {
	case "install", "update", "repair":
	default:
		writeFieldErrors(w, map[string]string{"mode": "must be install, update or repair"})
		return
	}
	if a.engine != nil && a.engine.ServerLocked(r.PathValue("id")) {
		writeError(w, http.StatusConflict, "SERVER_MAINTENANCE", "A restore is running on this server.")
		return
	}
	if !a.ops.begin(r.PathValue("id"), body.Mode) {
		writeError(w, http.StatusConflict, "SERVER_BUSY", "Another helper action is running on this server.")
		return
	}
	defer a.ops.end(r.PathValue("id"))
	// The action finishes even if the page is left or reloaded meanwhile.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Minute)
	defer cancel()
	res, err := a.servers.InstallHelper(ctx, actor(r), r.PathValue("id"), body.Mode)
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	// The definitions on the server must carry the transport recipient of
	// this build; reinstall them in the same privileged session.
	if a.engine != nil {
		n, failed, perr := a.engine.ReinstallPlans(ctx, actor(r), r.PathValue("id"))
		step := servers.Check{ID: "job_plans", Status: "ok", Detail: fmt.Sprintf("%d plan(s) reinstalled", n)}
		if perr != nil {
			step.Status, step.Detail = "warning", perr.Error()
		} else if len(failed) > 0 {
			step.Status, step.Detail = "warning", fmt.Sprintf("%d plan(s) reinstalled; failed: %s", n, strings.Join(failed, "; "))
		}
		res.Steps = append(res.Steps, step)
	}
	writeJSON(w, http.StatusOK, map[string]any{"steps": res.Steps, "server": a.viewServer(r, res.Server)})
}

func (a *API) helperRemove(w http.ResponseWriter, r *http.Request) {
	if !a.requireStepUp(w, r) {
		return
	}
	if !a.ops.begin(r.PathValue("id"), "remove") {
		writeError(w, http.StatusConflict, "SERVER_BUSY", "Another helper action is running on this server.")
		return
	}
	defer a.ops.end(r.PathValue("id"))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), remoteTimeout)
	defer cancel()
	res, err := a.servers.RemoveHelper(ctx, actor(r), r.PathValue("id"))
	if err != nil {
		a.writeServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"steps": res.Steps, "server": a.viewServer(r, res.Server)})
}
