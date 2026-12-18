package server

import (
	"net/http"

	"github.com/tezmanian/orvo/services/executor/internal/action"
	"github.com/tezmanian/orvo/services/executor/internal/audit"
)

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    action.Code `json:"code"`
	Message string      `json:"message"`
}

type actionResponse struct {
	Result any `json:"result"`
}

func writeActionError(w http.ResponseWriter, err error) {
	pub := action.PublicError(err)
	writeJSON(w, action.HTTPStatus(err), errorBody{Error: errorDetail{Code: pub.Code, Message: pub.Message}})
}

// handleConfirmation issues a confirmation token (POST /confirmations). The API
// calls it only after the user confirmed the destructive action in the UI.
func handleConfirmation(d *action.Dispatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := audit.WithRequestID(r.Context(), audit.NewRequestID())
		c, err := d.HandleConfirmation(ctx, r.Body)
		if err != nil {
			writeActionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, c)
	}
}

// handleAction executes one registered non-streaming action (POST /actions).
// Streaming actions use POST /actions/stream (see stream.go).
func handleAction(d *action.Dispatcher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := audit.WithRequestID(r.Context(), audit.NewRequestID())
		res, err := d.HandleAction(ctx, r.Body)
		if err != nil {
			writeActionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, actionResponse{Result: res})
	}
}
