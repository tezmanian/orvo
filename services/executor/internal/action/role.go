// Package action contains the executor's fixed action registry, the request
// envelope and the dispatcher that authorises every call (ADR 0002).
//
// There is deliberately no generic "run command" or "HTTP request" action.
package action

// Role is a user role. The names match the roles of the API
// (viewer < operator < admin).
type Role string

// Known roles, lowest privilege first.
const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

func (r Role) rank() int {
	switch r {
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleAdmin:
		return 3
	}
	return 0
}

// Valid reports whether r is a known role.
func (r Role) Valid() bool { return r.rank() > 0 }

// AtLeast reports whether r is a valid role with at least the privileges of
// min. Unknown roles never satisfy anything.
func (r Role) AtLeast(min Role) bool {
	return r.Valid() && min.Valid() && r.rank() >= min.rank()
}
