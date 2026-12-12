package httpapi

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

// apiError is the uniform error body.
type apiError struct {
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
	ErrorID string            `json:"error_id,omitempty"`
	Detail  map[string]any    `json:"detail,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": apiError{Code: code, Message: message}})
}

func writeFieldErrors(w http.ResponseWriter, fields map[string]string) {
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": apiError{
		Code: "VALIDATION_FAILED", Message: "One or more fields are invalid.", Fields: fields}})
}

func writeErrorDetail(w http.ResponseWriter, status int, code, message string, detail map[string]any) {
	writeJSON(w, status, map[string]any{"error": apiError{Code: code, Message: message, Detail: detail}})
}

// newErrorID creates an identifier that correlates a user-visible error with
// the log entry, e.g. APP-260930-031502-7K2QF.
func newErrorID() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 5)
	rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "APP-" + time.Now().UTC().Format("060102-150405") + "-" + string(b)
}

// internalError logs err with an error id and returns a generic message.
func (a *API) internalError(w http.ResponseWriter, r *http.Request, err error) {
	id := newErrorID()
	a.log.Error("internal error", "error_id", id, "method", r.Method, "path", r.URL.Path, "error", err)
	writeJSON(w, http.StatusInternalServerError, map[string]any{"error": apiError{
		Code: "INTERNAL_ERROR", Message: "An unexpected error occurred.", ErrorID: id}})
}

const maxJSONBody = 1 << 20

// decode parses a JSON body strictly (unknown fields rejected).
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json.")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "The request body is too large.")
			return false
		}
		msg := "The request body is not valid JSON."
		if strings.HasPrefix(err.Error(), "json: unknown field") {
			msg = fmt.Sprintf("Unknown field %s.", strings.TrimPrefix(err.Error(), "json: unknown field "))
		}
		writeError(w, http.StatusBadRequest, "INVALID_JSON", msg)
		return false
	}
	if dec.More() {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "The request body must contain a single JSON object.")
		return false
	}
	io.Copy(io.Discard, r.Body)
	return true
}
