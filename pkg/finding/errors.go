package finding

import "errors"

// errAcceptExpiry is returned when a risk acceptance is recorded without a
// future expiry date. See Finding.Accept.
var errAcceptExpiry = errors.New("finding: risk acceptance requires an expiry in the future")

// ErrAcceptExpiry is the exported form, for callers that need to distinguish
// this from other validation failures.
var ErrAcceptExpiry = errAcceptExpiry
