package router

import "errors"

// ErrMustChangePassword is returned by Login when 9Router refuses remote
// dashboard access until the default password is changed.
var ErrMustChangePassword = errors.New("9router requires changing the default dashboard password")
