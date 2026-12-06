// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package internal

import "errors"

import "github.com/go-netcore/abs/security"

type HandlerContext struct {
	_typ     uint
	_name    string
	_user    *security.ClaimsPrincipal
	_fail    bool
	_success bool
	_reasons error
}

func (t *HandlerContext) Ctor() {
	//t._reasons = errors.New("")
	t._fail = true
}

func (t *HandlerContext) Ctor_(typ uint, name string, user *security.ClaimsPrincipal) {
	t.Ctor()
	t._typ = typ
	t._name = name
	t._user = user
}

func (t *HandlerContext) User() *security.ClaimsPrincipal {
	return t._user
}

func (t *HandlerContext) Succeed() {
	t._fail = false
	t._success = true
}

func (t *HandlerContext) Fail(reason error) {
	t._success = false
	t._fail = true
	t._reasons = errors.Join(t._reasons, reason)
}

func (t *HandlerContext) Succeeded() bool {
	return t._success
}
func (t *HandlerContext) Failed() bool {
	return t._fail
}

func (t *HandlerContext) Reasons() error {
	return t._reasons
}
