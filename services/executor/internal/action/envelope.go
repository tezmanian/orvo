package action

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
)

// Limits for incoming bodies and fields.
const (
	MaxBodyBytes  = MaxParamsBytesCeiling + 4<<10
	maxTokenBytes = 128
	maxActionLen  = 128
)

var (
	userRE   = regexp.MustCompile(`^[A-Za-z0-9._@:-]{1,128}$`)
	targetRE = regexp.MustCompile(`^[A-Za-z0-9._@:/-]{1,255}$`)
)

// Envelope is the request from the API for one action.
type Envelope struct {
	User              string          `json:"user"`
	Role              string          `json:"role"`
	Action            string          `json:"action"`
	Target            string          `json:"target"`
	Params            json.RawMessage `json:"params,omitempty"`
	ConfirmationToken string          `json:"confirmationToken,omitempty"`
}

// ConfirmationRequest asks for a confirmation token (POST /confirmations).
type ConfirmationRequest struct {
	User   string `json:"user"`
	Role   string `json:"role"`
	Action string `json:"action"`
	Target string `json:"target"`

	// Params are the params of the intended action; the token is bound to
	// their digest.
	Params json.RawMessage `json:"params,omitempty"`
}

// decodeStrict reads at most MaxBodyBytes of one JSON object into v and
// rejects unknown fields and trailing data.
func decodeStrict(r io.Reader, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, MaxBodyBytes+1))
	if err != nil {
		return newError(CodeInvalidRequest, "cannot read request body")
	}
	if len(data) > MaxBodyBytes {
		return newError(CodeInvalidRequest, "request body too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return newError(CodeInvalidRequest, "request body is not a valid JSON object with known fields")
	}
	if _, err := dec.Token(); err != io.EOF {
		return newError(CodeInvalidRequest, "unexpected data after JSON object")
	}
	return nil
}

// DecodeEnvelope parses an envelope (without validating its fields).
func DecodeEnvelope(r io.Reader) (Envelope, error) {
	var e Envelope
	err := decodeStrict(r, &e)
	return e, err
}

func validateCommon(user, role, action, target string) (Role, error) {
	if !userRE.MatchString(user) {
		return "", newError(CodeInvalidRequest, "invalid user")
	}
	if !Role(role).Valid() {
		return "", newError(CodeInvalidRequest, "invalid role")
	}
	if len(action) == 0 || len(action) > maxActionLen {
		return "", newError(CodeInvalidRequest, "invalid action")
	}
	if !targetRE.MatchString(target) {
		return "", newError(CodeInvalidRequest, "invalid target")
	}
	return Role(role), nil
}

// Validate checks the envelope fields.
func (e Envelope) Validate() (Role, error) {
	role, err := validateCommon(e.User, e.Role, e.Action, e.Target)
	if err != nil {
		return "", err
	}
	if len(e.ConfirmationToken) > maxTokenBytes {
		return "", newError(CodeInvalidRequest, "invalid confirmation token")
	}
	return role, nil
}

// Validate checks the confirmation request fields.
func (c ConfirmationRequest) Validate() (Role, error) {
	return validateCommon(c.User, c.Role, c.Action, c.Target)
}
